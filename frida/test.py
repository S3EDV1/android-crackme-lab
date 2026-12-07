#!/usr/bin/env python3
"""Run the original OWASP UnCrackable Level 2 APK under Frida on the CI AVD."""
from __future__ import annotations

import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import frida

PKG = "owasp.mstg.uncrackable2"
EVIDENCE = Path("evidence")
EVIDENCE.mkdir(exist_ok=True)
LOG = EVIDENCE / "frida-runtime.txt"


def run(args: list[str], timeout: int = 60, check: bool = True) -> str:
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    output = (result.stdout or "") + (result.stderr or "")
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(args)}\n{output}")
    return output.strip()


def dump_ui() -> tuple[str, list[dict[str, str]]]:
    run(["adb", "shell", "uiautomator", "dump", "/sdcard/frida-ui.xml"], timeout=30, check=False)
    xml = run(["adb", "shell", "cat", "/sdcard/frida-ui.xml"], timeout=15, check=False)
    try:
        root = ET.fromstring(xml)
        nodes = [node.attrib for node in root.iter("node")]
    except ET.ParseError:
        nodes = []
    visible = " | ".join(n.get("text", "") for n in nodes if n.get("text"))
    return visible, nodes


def center(bounds: str | None) -> tuple[int, int] | None:
    if not bounds:
        return None
    try:
        left_top, right_bottom = bounds.strip("[]").split("][")
        x1, y1 = map(int, left_top.split(","))
        x2, y2 = map(int, right_bottom.split(","))
        return (x1 + x2) // 2, (y1 + y2) // 2
    except Exception:
        return None


def find_center(nodes: list[dict[str, str]], class_name: str) -> tuple[int, int] | None:
    for node in nodes:
        if node.get("class") == class_name:
            point = center(node.get("bounds"))
            if point:
                return point
    return None


def screenshot(name: str) -> None:
    with (EVIDENCE / name).open("wb") as output:
        subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=output, check=True)


def main() -> int:
    with LOG.open("w", encoding="utf-8") as log:
        def record(message: str) -> None:
            print(message, flush=True)
            log.write(message + "\n")
            log.flush()

        record("== Frida runtime test ==")
        record("adb root: " + run(["adb", "root"], check=False))
        run(["adb", "wait-for-device"], timeout=60)
        record("Device ABI: " + run(["adb", "shell", "getprop", "ro.product.cpu.abi"]))
        record("Frida server push: " + run(["adb", "push", "/tmp/frida-server", "/data/local/tmp/frida-server"]))
        run(["adb", "shell", "chmod", "755", "/data/local/tmp/frida-server"])
        run(["adb", "shell", "pkill", "-f", "frida-server"], check=False)
        run(["adb", "shell", "nohup /data/local/tmp/frida-server >/data/local/tmp/frida-server.log 2>&1 &"], check=False)
        time.sleep(2)

        device = frida.get_usb_device(timeout=20)
        record("Frida device connected: " + device.name)
        record("Host Frida version: " + frida.__version__)

        run(["adb", "uninstall", PKG], check=False)
        run(["adb", "install", "out/original.apk"], timeout=90)
        run(["adb", "shell", "am", "force-stop", PKG], check=False)
        pid = device.spawn([PKG])
        record(f"Spawned original OWASP APK pid={pid}")
        session = device.attach(pid)
        source = Path("frida/observe.js").read_text(encoding="utf-8")
        script = session.create_script(source)
        script.on("message", lambda message, data: record("Frida message: " + str(message)))
        script.load()
        device.resume(pid)
        record("Original APK resumed under Frida")
        time.sleep(6)

        visible, nodes = dump_ui()
        record("Launch UI: " + visible)
        screenshot("frida-launch.png")
        if "Root detected" in visible or "Debugger detected" in visible or not any(
            n.get("class") == "android.widget.EditText" for n in nodes
        ):
            record("FAIL: expected app form did not remain visible under Frida")
            return 1

        edit = find_center(nodes, "android.widget.EditText")
        if not edit:
            record("FAIL: secret input field not found")
            return 1
        run(["adb", "shell", "input", "tap", str(edit[0]), str(edit[1])])
        time.sleep(1)
        run(["adb", "shell", "input", "text", "Thanks%sf%mall%sthe%sfish"])
        time.sleep(1)
        run(["adb", "shell", "input", "keyevent", "4"])
        time.sleep(1)
        _, nodes = dump_ui()
        button = find_center(nodes, "android.widget.Button")
        if not button:
            record("FAIL: Verify button not found")
            return 1
        run(["adb", "shell", "input", "tap", str(button[0]), str(button[1])])
        time.sleep(2)
        visible, _ = dump_ui()
        record("Validation UI: " + visible)
        screenshot("frida-result.png")
        if "Success" not in visible or "correct secret" not in visible:
            record("FAIL: original APK did not reach its success dialog")
            return 1
        record("PASS: original APK ran under Frida without repacking; runtime hooks handled the OWASP lab root/anti-debug checks")
        return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FRIDA TEST ERROR: {exc}", file=sys.stderr)
        raise
