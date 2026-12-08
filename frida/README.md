# Dynamic analysis agent (Frida)

`observe.js` is the agent. It is **not** loaded as-is: it is compiled into
`observe.bundle.js` first, and the compiled file is what the test pushes into
the app.

## Why the bundle exists

Frida 17.0.0 removed the Java, Objective-C and Swift bridges from the GumJS
runtime. From the release notes at <https://frida.re/docs/bridges/>:

> Starting with Frida 17.0.0, bridges are no longer bundled with Frida's GumJS
> runtime ... users now have to explicitly pull in the bridges they want to use.
> The Frida REPL and `frida-trace` do however come with all three bridges bundled.

A plain script loaded through `session.create_script()` therefore has no global
`Java`, and the first reference to it throws
`ReferenceError: 'Java' is not defined`. That is exactly what run
[47948789357](https://github.com/S3EDV1/android-crackme-lab/actions/runs/47948789357)
hit: the error came from `<eval>` at line 7 of the script, which is the
`Java.perform(...)` call.

The documented fix is to import the bridge and bundle it:

```js
import Java from 'frida-java-bridge';
```

```sh
npm ci
npm run build     # frida-compile frida/observe.js -o frida/observe.bundle.js -c
```

The REPL and `frida-trace` bundle the bridges themselves, but they are
interactive tools, so they are not used here: the test has to run unattended in
CI against a specific spawned process.

## What the agent does, in order

1. **bootstrap** - before touching Java: process id, arch, Frida version, script
   runtime, thread count, the full module list, and `libfoo.so` with its
   exported symbols.
2. **java** - `Java.available`, `Java.androidVersion`, the loaded class count and
   every `sg.vantagepoint.*` class. Hooks are installed here, retried for up to
   15 s because a spawned process has not necessarily loaded the app's dex yet.
   The agent then sends `ready`.
3. **observations** - each hook reports what it actually saw:
   - `sg.vantagepoint.a.b.a/b/c` (root heuristics) - real result, then `false`
   - `sg.vantagepoint.a.a.a(Context)` (debuggable check) - real result, then `false`
   - `MainActivity.init()` - intercepted, `g_initialized` set at the ABI-specific
     offset instead of starting the fork/ptrace anti-debug
   - `CodeCheck.a(String)` - logs the input and the **real** native result
   - `libfoo.so!strncmp` - logs input and expected bytes for the 23-byte compare

`test.py` resumes the process right after loading the agent and then waits for
`ready` before it touches the UI, recording how long the hooks took to install.
The resume cannot be gated on `ready`: `Java.perform()` queues its callback
until the bridge knows the app's class loader, and it learns that from
`ActivityThread.getPackageInfo`, which only runs once the app starts. The bridge
installs its hook for that call while the process is still suspended, so the
hooks still land before `MainActivity.onCreate`. Gating the resume on the
callback deadlocks the run, which is what happened in run
[47981142362](https://github.com/S3EDV1/android-crackme-lab/actions/runs/47981142362).

## Running it

```sh
npm ci && npm run build     # builds observe.bundle.js, control.bundle.js, antidebug.bundle.js
python3 drive.py            # builds/installs the patched build and its controls
python3 frida/test.py control    # anti-debug untouched: expect the app to die
python3 frida/test.py antidebug  # anti-debug runs, libfoo fork/waitpid adjusted
python3 frida/test.py observe    # init() intercepted (the earlier lab behaviour)
```

All three spawn the **original** APK and share one agent (`agent.js`); the only
difference is how `MainActivity.init()` and the native anti-debug are handled.
`frida/ANTIDEBUG.md` explains the disassembly behind `control` and `antidebug`.

Each run reports its stages (`frida-server`, `session`, `script`, `runtime
data`, `process`, `app check`) and writes `evidence/<mode>-runtime.txt`,
`evidence/<mode>-messages.json` and screenshots. `control` and `antidebug`
assert opposite outcomes: the control fails the run if the app reaches its
form, and the other two fail it if it does not.

The CI emulator is x86_64, so the offsets used at runtime are the x86_64 ones.
The arm64/arm offsets in `observe.js` are listed for completeness and are not
exercised there.
