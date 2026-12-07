#!/usr/bin/env python3
"""
Drives the UnCrackable Level 2 check on a booted emulator and captures evidence.

Three cases, same emulator session:
  01-original   untouched APK                  -> expect the root check to block the app
  02-dex-only   Java checks stubbed, native as-is -> expect the wrong input to be REJECTED
  03-patched    Java checks stubbed + native bar() patched -> expect the same input to PASS

02 is the control: it proves the native patch is what makes 03 pass, not the dex stubs.

Exit code 0 only if 03 shows the success dialog.
"""

import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

PKG = "owasp.mstg.uncrackable2"
ACT = f"{PKG}/sg.vantagepoint.uncrackable2.MainActivity"
# 23 characters, deliberately not the real secret, so a pass can only come from the patch
WRONG = "wrongwrongwrongwrongwro"

EV = "evidence"


def sh(cmd, timeout=180):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)


def boot_wait():
    for _ in range(90):
        if sh("adb shell getprop sys.boot_completed").stdout.strip() == "1":
            return True
        time.sleep(2)
    return False


def dump():
    for _ in range(8):
        sh("adb shell uiautomator dump /sdcard/ui.xml")
        r = sh("adb shell cat /sdcard/ui.xml")
        if "<hierarchy" in r.stdout:
            return r.stdout
        time.sleep(1)
    return ""


def nodes(xml):
    try:
        return [n.attrib for n in ET.fromstring(xml).iter("node")]
    except Exception:
        return []


def center(bounds):
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds or "")
    if not m:
        return None
    x1, y1, x2, y2 = map(int, m.groups())
    return (x1 + x2) // 2, (y1 + y2) // 2


def find(ns, cls):
    for n in ns:
        if n.get("class") == cls:
            c = center(n.get("bounds"))
            if c:
                return c
    return None


def ui_text(ns):
    return " | ".join(n.get("text", "") for n in ns if n.get("text"))


def shot(path):
    with open(path, "wb") as fh:
        subprocess.run("adb exec-out screencap -p", shell=True, stdout=fh)
    print(f"  screenshot {path} ({os.path.getsize(path)} bytes)")


def logcat(path):
    with open(path, "w") as fh:
        fh.write(sh("adb logcat -d -v threadtime").stdout)
    print(f"  logcat {path}")


def run_case(label, apk, expect):
    print(f"\n=== {label}: {apk} (expect {expect}) ===")
    sh(f"adb uninstall {PKG}")
    r = sh(f"adb install -r -d {apk}")
    print("  install:", (r.stdout + r.stderr).strip().replace("\n", " "))
    if "Success" not in r.stdout:
        return "install-failed", ""
    sh("adb logcat -c")
    r = sh(f"adb shell am start -W -n {ACT}")
    print("  start:", r.stdout.strip().replace("\n", " "))
    time.sleep(6)

    ns = nodes(dump())
    seen = ui_text(ns)
    print("  ui:", seen[:400])
    shot(f"{EV}/{label}-1-launch.png")

    if "Root detected" in seen or "Debugger detected" in seen or "debuggable" in seen.lower():
        logcat(f"{EV}/{label}-logcat.txt")
        return "blocked", seen

    edit = find(ns, "android.widget.EditText")
    if not edit:
        logcat(f"{EV}/{label}-logcat.txt")
        return "no-input", seen
    button = find(ns, "android.widget.Button")

    sh(f"adb shell input tap {edit[0]} {edit[1]}")
    time.sleep(1)
    sh(f"adb shell input text {WRONG}")
    time.sleep(1)
    # close the soft keyboard so the button is not covered by it
    sh("adb shell input keyevent 4")
    time.sleep(1)

    ns = nodes(dump())
    fresh = find(ns, "android.widget.Button")
    button = fresh or button
    if not button:
        logcat(f"{EV}/{label}-logcat.txt")
        return "no-button", ui_text(ns)

    sh(f"adb shell input tap {button[0]} {button[1]}")
    time.sleep(3)
    ns = nodes(dump())
    after = ui_text(ns)
    print("  after tap:", after[:400])
    shot(f"{EV}/{label}-2-result.png")
    logcat(f"{EV}/{label}-logcat.txt")

    if "Success" in after or "correct secret" in after:
        return "success", after
    if "Nope" in after or "not it" in after:
        return "rejected", after
    return "unknown", after


def main():
    os.makedirs(EV, exist_ok=True)
    if not boot_wait():
        print("emulator never finished booting")
        return 2
    for prop in ("ro.build.version.release", "ro.build.version.sdk", "ro.build.tags",
                 "ro.product.cpu.abi", "ro.kernel.qemu"):
        print(f"{prop} = {sh('adb shell getprop ' + prop).stdout.strip()}")
    with open(f"{EV}/device.txt", "w") as fh:
        fh.write(sh("adb shell getprop").stdout)

    results = {}
    for label, apk, expect in (
        ("01-original", "out/original.apk", "blocked"),
        ("02-dex-only", "out/dex-only.apk", "rejected"),
        ("03-patched", "out/patched.apk", "success"),
    ):
        if not os.path.exists(apk):
            results[label] = "missing-apk"
            continue
        outcome, _ = run_case(label, apk, expect)
        results[label] = outcome
        print(f"  -> {label}: {outcome} (expected {expect})")

    print("\nSUMMARY", results)
    ok = results.get("03-patched") == "success"
    if results.get("02-dex-only") not in ("rejected", "blocked", None):
        print("NOTE: control case did not reject; see evidence")
    if not ok:
        print("FAIL: the patched build did not reach the success dialog")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
