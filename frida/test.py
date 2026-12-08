#!/usr/bin/env python3
"""Run the original OWASP UnCrackable Level 2 APK under Frida on the CI AVD.

    python3 frida/test.py control     # anti-debug untouched: fork, tracer, watchdog
    python3 frida/test.py antidebug   # anti-debug runs, libfoo fork/waitpid adjusted
    python3 frida/test.py observe     # init() intercepted, agent sets the flag

The run is reported in stages so that a connected session is never mistaken for
a working hook:

    [frida-server]  the server binary on the device reports a version and runs
    [session]       frida attached to the spawned app process
    [script]        the agent loaded, imported the Java bridge, installed hooks
    [runtime data]  process/module/symbol/thread/class facts read off the device
    [process]       pid set, ppid and TracerPid over time (who is tracing whom)
    [app check]     the app's own root, anti-debug and native check under hooks

control and antidebug are the two halves of the same experiment and assert
different things, so each run exits non-zero when its own expectation is not
met. Everything lands in evidence/<mode>-*.txt|png.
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
EVIDENCE = Path("evidence")
EVIDENCE.mkdir(exist_ok=True)

# 23 characters, recovered statically in FINDINGS.md. `%s` is adb's escape for a
# space in `input text`, so this types "Thanks for all the fish". The APK is not
# modified; this is the value a user would type.
SECRET = "Thanks%sfor%sall%sthe%sfish"
SECRET_PLAIN = SECRET.replace("%s", " ")
assert len(SECRET_PLAIN) == 23, f"secret must be 23 characters, got {len(SECRET_PLAIN)}"

MODES = {
    "control": {
        "bundle": "frida/control.bundle.js",
        "what": "nothing about the anti-debug touched: init() runs its real fork/ptrace monitor",
    },
    "antidebug": {
        "bundle": "frida/antidebug.bundle.js",
        "what": "init() runs untouched; libfoo.so fork/waitpid adjusted so the monitor sees a crashed child",
    },
    "observe": {
        "bundle": "frida/observe.bundle.js",
        "what": "MainActivity.init() intercepted, the agent writes g_initialized",
    },
}

PROC_CMD = (
    'p=$(pidof ' + PKG + '); echo "pids=$p"; '
    'for i in $p; do echo "tracer[$i]=$(grep TracerPid /proc/$i/status 2>/dev/null | cut -f2)"; done; '
    'ps -A -o PID,PPID,NAME | grep -i uncrackable | grep -v grep'
)

LINES: list[str] = []
MESSAGES: list[dict] = []
PAYLOADS: list[dict] = []
READY = threading.Event()
ERRORS: list[dict] = []


def record(message: str) -> None:
    print(message, flush=True)
    LINES.append(message)


def stage(name: str, ok: bool, detail: str = "") -> bool:
    record(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")
    return ok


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
            "  [agent] bootstrap: mode={} pid={} arch={} frida={} runtime={} modules={} threads={}".format(
                payload.get("mode"), payload.get("pid"), payload.get("arch"), payload.get("fridaVersion"),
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


def parse_proc(out: str) -> tuple[list[str], dict[str, str]]:
    pids: list[str] = []
    tracer: dict[str, str] = {}
    for raw in out.splitlines():
        line = raw.strip()
        if line.startswith("pids="):
            pids = line[len("pids="):].split()
        elif line.startswith("tracer[") and "]=" in line:
            pid = line[len("tracer["):line.index("]")]
            tracer[pid] = line.split("]=", 1)[1].strip()
    return pids, tracer


def probe_process(seconds: float) -> dict:
    """Sample pid set, TracerPid and ps lines, recording every change."""
    started = time.time()
    pids: list[str] = []
    tracer: dict[str, str] = {}
    gone = False
    last = None
    while time.time() - started < seconds:
        out = run(["adb", "shell", PROC_CMD], check=False)
        if out != last:
            record(f"  [proc] t+{time.time() - started:.1f}s " + " ;; ".join(l for l in out.splitlines() if l.strip()))
            last = out
        pids, tracer = parse_proc(out)
        if not pids:
            gone = True
            record(f"  [proc] the {PKG} process is gone at t+{time.time() - started:.1f}s")
            break
        time.sleep(0.5)
    return {"pids": pids, "tracer": tracer, "gone": gone}


def drive_ui(mode: str) -> tuple[bool, str, bool]:
    """Screenshot the app, type the secret if the form is up, return (form, text, passed)."""
    visible, nodes = dump_ui()
    record("launch UI: " + visible)
    screenshot(f"{mode}-launch.png")
    form_visible = any(n.get("class") == "android.widget.EditText" for n in nodes)
    if not form_visible:
        return False, visible, False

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
        return True, visible, False
    run(["adb", "shell", "input", "tap", str(button[0]), str(button[1])])
    time.sleep(2)
    visible, _ = dump_ui()
    record("validation UI: " + visible)
    screenshot(f"{mode}-result.png")
    return True, visible, ("Success" in visible and "correct secret" in visible)


def grab_logcat(mode: str) -> None:
    """Keep the device log lines that explain a death, if there was one."""
    out = run(["adb", "logcat", "-d", "-v", "brief", "-t", "4000"], check=False)
    keep = [
        line for line in out.splitlines()
        if "uncrackable" in line.lower() or "Fatal" in line or "DEBUG" in line
        or "am_proc_died" in line or "am_crash" in line or "libc" in line
    ]
    (EVIDENCE / f"{mode}-logcat.txt").write_text("\n".join(keep) + "\n", encoding="utf-8")
    for line in keep:
        if "Fatal" in line or "am_proc_died" in line or "am_crash" in line:
            record("  [logcat] " + line.strip())


def cleanup() -> None:
    run(["adb", "shell", "am", "force-stop", PKG], check=False)
    run(["adb", "shell", "pkill -f " + PKG], check=False)
    run(["adb", "uninstall", PKG], check=False)


def main(mode: str) -> int:
    cfg = MODES[mode]
    bundle = Path(cfg["bundle"])
    ok = True

    record(f"== Frida runtime test: {mode} ==")
    record(f"mode: {cfg['what']}")
    record("host frida-python: " + frida.__version__)
    record("agent bundle: " + str(bundle) + (" (" + str(bundle.stat().st_size) + " bytes)" if bundle.exists() else " MISSING"))
    if not bundle.exists():
        stage("script", False, f"{bundle} not built; run npm run build")
        return 1
    if not Path(APK).exists():
        stage("app check", False, f"{APK} not built by the previous step")
        return 1

    # ---------------------------------------------------------------- server
    run(["adb", "root"], check=False)
    run(["adb", "wait-for-device"], timeout=60)
    record("device ABI: " + run(["adb", "shell", "getprop", "ro.product.cpu.abi"]))
    record("frida-server push: " + run(["adb", "push", "/tmp/frida-server", "/data/local/tmp/frida-server"]))
    run(["adb", "shell", "chmod", "755", "/data/local/tmp/frida-server"])
    server_version = run(["adb", "shell", "/data/local/tmp/frida-server --version"], check=False)
    run(["adb", "shell", "pkill -f frida-server"], check=False)
    time.sleep(1)
    run(["adb", "shell", "nohup /data/local/tmp/frida-server >/data/local/tmp/frida-server.log 2>&1 &"], check=False)
    time.sleep(3)
    server_pid = run(["adb", "shell", "pidof frida-server"], check=False)
    if server_version and server_pid:
        stage("frida-server", True, f"version {server_version}, running as pid {server_pid}")
    else:
        ok = False
        stage("frida-server", False, f"version={server_version!r} pid={server_pid!r}")
        record("frida-server log: " + run(["adb", "shell", "cat", "/data/local/tmp/frida-server.log"], check=False)[:800])

    # ---------------------------------------------------------------- session
    cleanup()
    device = frida.get_usb_device(timeout=30)
    processes = device.enumerate_processes()
    record(f"frida device: {device.name} (id={device.id}), sees {len(processes)} processes")
    record("install original APK: " + run(["adb", "install", APK], timeout=120))
    run(["adb", "shell", "am", "force-stop", PKG], check=False)
    pid = device.spawn([PKG])
    session = device.attach(pid)
    stage("session", True, f"attached to spawned {PKG} pid={pid} on {device.name}")

    # ---------------------------------------------------------------- script
    script = session.create_script(bundle.read_text(encoding="utf-8"))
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

    # ---------------------------------------------------------------- process
    sample = probe_process(8.0)
    pids = sample["pids"]
    child = [p for p in pids if p != str(pid)]
    tracer = sample["tracer"].get(str(pid))

    if mode == "control":
        ok = stage(
            "anti-debug forked and traced the app",
            bool(child) and tracer == child[0],
            f"pids={pids} TracerPid[{pid}]={tracer} forked child={child}",
        ) and ok
        form_visible, visible, passed = drive_ui(mode)
        ok = stage(
            "app reached its form with the anti-debug live",
            form_visible,
            visible + ("" if form_visible else f" (process gone={sample['gone']})"),
        ) and ok
        if form_visible:
            record(f"  secret check under the live anti-debug: {'Success' if passed else 'no success dialog'}")
        if child:
            record(f"killing the monitor's child pid {child[0]}: that is the unexpected-death branch at libfoo.so+0x883/0x891")
            run(["adb", "shell", "kill -9 " + child[0]], check=False)
            after = probe_process(8.0)
            ok = stage(
                "the monitor's watchdog is armed",
                after["gone"],
                "the app died after its child was killed" if after["gone"]
                else f"the app survived with pids={after['pids']}",
            ) and ok
        else:
            ok = stage("the monitor's watchdog is armed", False, "no child process to kill") and ok
    else:
        clean = (not child) and (tracer in (None, "0"))
        ok = stage(
            "no child process and no tracer",
            clean,
            f"pids={pids} TracerPid[{pid}]={tracer}",
        ) and ok
        form_visible, visible, passed = drive_ui(mode)
        if "Root detected" in visible or "Debugger detected" in visible:
            ok = stage("app check", False, "the app's own check fired: " + visible) and ok
        elif not form_visible:
            ok = stage("app check", False, "no input field: " + visible + f" (process gone={sample['gone']})") and ok
        else:
            ok = stage("app check", passed, visible) and ok

    if session:
        try:
            session.detach()
        except Exception:
            pass
    grab_logcat(mode)
    cleanup()
    return 0 if ok else 1


if __name__ == "__main__":
    mode_arg = sys.argv[1] if len(sys.argv) > 1 else "observe"
    if mode_arg not in MODES:
        print(f"unknown mode {mode_arg!r}; use one of {', '.join(MODES)}", file=sys.stderr)
        raise SystemExit(2)
    try:
        raise SystemExit(main(mode_arg))
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - the log must survive any failure
        record(f"FRIDA TEST ERROR: {exc}")
        raise
    finally:
        (EVIDENCE / f"{mode_arg}-messages.json").write_text(json.dumps(MESSAGES, indent=1)[:2_000_000], encoding="utf-8")
        (EVIDENCE / f"{mode_arg}-runtime.txt").write_text("\n".join(LINES) + "\n", encoding="utf-8")
