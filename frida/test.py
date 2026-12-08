#!/usr/bin/env python3
"""Run the original OWASP UnCrackable Level 2 APK under Frida on the CI AVD.

The run is reported in stages so that a connected session is never mistaken for
a working hook:

    [frida-server]  the server binary on the device reports a version and runs
    [session]       frida attached to the spawned app process
    [script]        the agent loaded, imported the Java bridge, installed hooks
    [runtime data]  process/module/symbol/thread/class facts read off the device
    [app check]     the app's own root, anti-debug and native check under hooks

Every stage prints one PASS/FAIL line and the whole transcript is written to
evidence/frida-runtime.txt, with the raw agent messages in
evidence/frida-messages.json.
"""
from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import frida

PKG = "owasp.mstg.uncrackable2"
APK = "out/original.apk"
BUNDLE = Path("frida/observe.bundle.js")
EVIDENCE = Path("evidence")
EVIDENCE.mkdir(exist_ok=True)
LOG = EVIDENCE / "frida-runtime.txt"

# 23 characters, recovered statically in FINDINGS.md. `%s` is adb's escape for a
# space in `input text`, so this types "Thanks for all the fish". The APK is not
# modified; this is the value a user would type.
SECRET = "Thanks%sfor%sall%sthe%sfish"
SECRET_PLAIN = SECRET.replace("%s", " ")
assert len(SECRET_PLAIN) == 23, f"secret must be 23 characters, got {len(SECRET_PLAIN)}: {SECRET_PLAIN!r}"

LINES: list[str] = []
MESSAGES: list[dict] = []
PAYLOADS: list[dict] = []
READY = threading.Event()
ERRORS: list[dict] = []


def record(message: str) -> None:
    print(message, flush=True)
    LINES.append(message)


def stage(name: str, ok: bool, detail: str = "") -> None:
    record(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")


def run(args: list[str], timeout: int = 60, check: bool = True) -> str:
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    output = ((result.stdout or "") + (result.stderr or "")).strip()
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(args)}\n{output}")
    return output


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


def on_message(message: dict, data: bytes | None) -> None:
    MESSAGES.append(message)
    kind = message.get("type")
    if kind == "error":
        ERRORS.append(message)
        record("  [agent] script error: " + str(message.get("description") or message))
        READY.set()
        return
    if kind != "send":
        record("  [agent] " + str(message))
        return
    payload = message.get("payload") or {}
    PAYLOADS.append(payload)
    tag = payload.get("type")
    if tag == "lab":
        record("  [agent] " + str(payload.get("message")))
    elif tag == "bootstrap":
        record(
            "  [agent] bootstrap: pid={} arch={} frida={} runtime={} modules={} threads={}".format(
                payload.get("pid"), payload.get("arch"), payload.get("fridaVersion"),
                payload.get("scriptRuntime"), payload.get("moduleCount"), payload.get("threadCount"),
            )
        )
    elif tag == "java":
        record(
            "  [agent] java: available={} android={} loadedClasses={} appClasses={}".format(
                payload.get("available"), payload.get("androidVersion"),
                payload.get("classCount"), payload.get("appClasses"),
            )
        )
    elif tag == "ready":
        record(f"  [agent] ready after {payload.get('attempts')} install attempt(s)")
        READY.set()
    elif tag == "error":
        ERRORS.append(payload)
        record("  [agent] ERROR: {} {}".format(payload.get("message"), payload.get("stack") or ""))
        READY.set()
    else:
        record("  [agent] " + json.dumps(payload)[:400])


def payload_of(kind: str) -> dict:
    for payload in PAYLOADS:
        if payload.get("type") == kind:
            return payload
    return {}


def main() -> int:
    ok = True

    record("== Frida runtime test ==")
    record("host frida-python: " + frida.__version__)
    record("agent bundle: " + str(BUNDLE) + (" (" + str(BUNDLE.stat().st_size) + " bytes)" if BUNDLE.exists() else " MISSING"))
    if not BUNDLE.exists():
        stage("script", False, f"{BUNDLE} not built; run frida-compile (see frida/README)")
        return 1
    if not Path(APK).exists():
        stage("app check", False, f"{APK} not built by the previous step")
        return 1

    # ---------------------------------------------------------------- server
    run(["adb", "root"], check=False)
    run(["adb", "wait-for-device"], timeout=60)
    abi = run(["adb", "shell", "getprop", "ro.product.cpu.abi"])
    record("device ABI: " + abi)
    pushed = run(["adb", "push", "/tmp/frida-server", "/data/local/tmp/frida-server"])
    record("frida-server push: " + pushed)
    run(["adb", "shell", "chmod", "755", "/data/local/tmp/frida-server"])
    server_version = run(["adb", "shell", "/data/local/tmp/frida-server --version"], check=False)
    run(["adb", "shell", "pkill", "-f", "frida-server"], check=False)
    time.sleep(1)
    run(
        ["adb", "shell", "nohup /data/local/tmp/frida-server >/data/local/tmp/frida-server.log 2>&1 &"],
        check=False,
    )
    time.sleep(3)
    server_pid = run(["adb", "shell", "pidof frida-server"], check=False)
    if server_version and server_pid:
        stage("frida-server", True, f"version {server_version}, running as pid {server_pid}")
    else:
        ok = False
        stage("frida-server", False, f"version={server_version!r} pid={server_pid!r}")
        record("frida-server log: " + run(["adb", "shell", "cat", "/data/local/tmp/frida-server.log"], check=False)[:800])

    # ---------------------------------------------------------------- session
    device = frida.get_usb_device(timeout=30)
    processes = device.enumerate_processes()
    record(f"frida device: {device.name} (id={device.id}), sees {len(processes)} processes")
    run(["adb", "uninstall", PKG], check=False)
    record("install original APK: " + run(["adb", "install", APK], timeout=120))
    run(["adb", "shell", "am", "force-stop", PKG], check=False)
    pid = device.spawn([PKG])
    session = device.attach(pid)
    stage("session", True, f"attached to spawned {PKG} pid={pid} on {device.name}")

    # ---------------------------------------------------------------- script
    script = session.create_script(BUNDLE.read_text(encoding="utf-8"))
    script.on("message", on_message)
    script.load()
    # The Java bridge can only hand the agent the app's class loader once the app
    # starts (ActivityThread.getPackageInfo), so the process has to run before
    # the hooks can install. The bridge places that hook while the process is
    # still suspended, so the hooks still land before MainActivity.onCreate.
    started = time.time()
    device.resume(pid)
    record("original APK resumed under Frida")
    if not READY.wait(90):
        ok = False
        stage("script", False, "no ready or error signal from the agent within 90s of resume")
    elif ERRORS:
        ok = False
        first = ERRORS[0]
        stage("script", False, "agent reported: " + str(first.get("message") or first.get("description")))
    else:
        lab_notes = [p for p in PAYLOADS if p.get("type") == "lab"]
        record(f"  hooks ready {time.time() - started:.1f}s after resume")
        stage("script", True, f"bundle loaded, Java bridge imported, {len(lab_notes)} agent messages, hooks installed")

    # ---------------------------------------------------------------- runtime data
    boot = payload_of("bootstrap")
    java = payload_of("java")
    libfoo = java.get("libfoo") or {}
    exports = libfoo.get("exports") or []
    imports = libfoo.get("imports") or []
    if boot and java and java.get("available") and libfoo:
        stage(
            "runtime data",
            True,
            "pid={} arch={} modules={} threads={} loader={} libfoo={} symbols={} imports={} loadedClasses={} appClasses={}".format(
                boot.get("pid"), boot.get("arch"), java.get("moduleCount"), boot.get("threadCount"),
                java.get("classLoader"), libfoo.get("base"), len(exports), len(imports),
                java.get("classCount"), len(java.get("appClasses") or []),
            ),
        )
    else:
        ok = False
        stage("runtime data", False, f"bootstrap={'ok' if boot else 'missing'} java={java.get('available')} libfoo={'ok' if libfoo else 'missing'}")

    # ---------------------------------------------------------------- app check
    record("the app has been running under the agent since the resume above")
    time.sleep(4)
    visible, nodes = dump_ui()
    record("launch UI: " + visible)
    screenshot("frida-launch.png")
    if "Root detected" in visible or "Debugger detected" in visible:
        ok = False
        stage("app check", False, "the app's own check fired: " + visible)
    elif not any(n.get("class") == "android.widget.EditText" for n in nodes):
        ok = False
        stage("app check", False, "no input field: " + visible)
    else:
        edit = find_center(nodes, "android.widget.EditText")
        record(f"typing {SECRET_PLAIN!r} ({len(SECRET_PLAIN)} chars)")
        run(["adb", "shell", "input", "tap", str(edit[0]), str(edit[1])])
        time.sleep(1)
        run(["adb", "shell", "input", "text", SECRET])
        time.sleep(1)
        run(["adb", "shell", "input", "keyevent", "4"])
        time.sleep(1)
        _, nodes = dump_ui()
        button = find_center(nodes, "android.widget.Button")
        if not button:
            ok = False
            stage("app check", False, "Verify button not found")
        else:
            run(["adb", "shell", "input", "tap", str(button[0]), str(button[1])])
            time.sleep(2)
            visible, _ = dump_ui()
            record("validation UI: " + visible)
            screenshot("frida-result.png")
            passed = "Success" in visible and "correct secret" in visible
            ok = ok and passed
            stage("app check", passed, visible)

    if session:
        try:
            session.detach()
        except Exception:
            pass
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - the log must survive any failure
        record(f"FRIDA TEST ERROR: {exc}")
        raise
    finally:
        (EVIDENCE / "frida-messages.json").write_text(json.dumps(MESSAGES, indent=1)[:2_000_000], encoding="utf-8")
        LOG.write_text("\n".join(LINES) + "\n", encoding="utf-8")
