# The native anti-debug in `libfoo.so`, and how the agent beats it

Everything below is read off the shipped `lib/x86_64/libfoo.so` in this repo's
APK (`UnCrackable-Level2.apk`, sha256 `0e154f2a...`). `.text` vaddr equals file
offset in this library, so the addresses are also byte offsets.

## What the app does

`Java_sg_vantagepoint_uncrackable2_MainActivity_init` at **0x10d0**:

```
10d0  push %rax
10d1  call 0x8a0                 ; anti_debug()
10d6  movb $1, 0x400c(%rip)      ; g_initialized = 1
10dd  pop %rax
10de  ret
```

`anti_debug` at **0x8a0** forks and then splits:

| address | parent path | child path |
| --- | --- | --- |
| 0x8b5 | `call fork@plt` (the only fork call in the library) | |
| 0x8c0 | `test eax,eax` / `je 0x8de` picks the child | |
| 0x8c4-0x8d4 | `pthread_create(&t, 0, 0x870, 0)` starts the monitor thread | |
| 0x8de | | `getppid`, then `ptrace(PTRACE_ATTACH, ppid)` at 0x8f2 |
| 0x8f7 | | if attach failed, return |
| 0x908 | | `waitpid(ppid)` until the parent stops |
| 0x91a | | `ptrace(PTRACE_CONT, ppid)` |
| 0x926-0x96c | | loop: if `WIFSTOPPED` continue the parent, else `_exit(0)` at 0x988 |

The monitor thread at **0x870**:

```
870  mov 0x4008(%rip),%edi     ; child pid stored by the parent
877  lea 0x4(%rsp),%rsi        ; &status
87e  call waitpid@plt
883  cmpl $0xb,0x4(%rsp)       ; raw status == 11 (SIGSEGV)?
888  jne 0x891
88a  pthread_exit              ; looked like a crash: thread ends quietly
891  _exit(0)                  ; anything else: the whole app exits
```

So the whole check reduces to one question: **does the child report raw wait
status 11?** If it does, the app carries on and `bar()` (0x10fd `cmpb $1,0x400c`)
works. If it does not, the app calls `_exit(0)` from the monitor thread and the
user never sees the form.

## What the agent changes (`frida/antidebug.js`)

| target | address | call site | mechanism | effect |
| --- | --- | --- | --- | --- |
| `anti_debug` | 0x8a0 | 0x10d1 | `Interceptor.attach` | observe only, the function still runs |
| `init` | 0x10d0 | `onCreate` | `Interceptor.attach` | observe only, logs `g_initialized` before and after |
| `fork@plt` | 0x7c0 | 0x8b5 | `Interceptor.replace` | returns a fake child pid, so the child branch at 0x8de never runs and no process is created |
| `waitpid@plt` | 0x790 | 0x87e (monitor) | `Interceptor.replace` | for the fake pid only: writes status 11 into `&status` and returns, so the monitor takes `pthread_exit` at 0x88a |
| `ptrace@plt` | 0x7f0 | 0x8f2, 0x91a, 0x959 | not hooked | child-only, unreachable once fork is neutralised |
| `_exit@plt` | 0x7b0 | 0x893, 0x988 | not hooked | 0x988 is child-only; 0x893 is skipped because the monitor sees status 11 |

`waitpid@plt` forwards every other call to the real `waitpid`, and `init()` is
never intercepted: the app writes `g_initialized` itself, which the log shows as
`0 -> 1` between `init() entered` and `init() returned`.

### Why the PLT stubs and not libc

`fork` and `waitpid` are used by ART and by Frida itself, so replacing them
process-wide would perturb the runtime and the instrumentation. The PLT stubs at
0x7c0 and 0x790 are private copies inside `libfoo.so`, and `libfoo.so` calls
`fork` exactly once (0x8b5), so the replacement cannot touch anything else.

### What this does and does not prove

It proves the monitor's decision logic runs and is fed the values it wants: the
fork returns a pid, the monitor waits on it, and the status it reads is 11. It
does not prove the child would really segfault in a release build; the child is
never created here.

### Two pitfalls this exercise hit

- Hooking `dlopen`/`android_dlopen_ext` to notice when `libfoo.so` loads breaks
  the process: the linker attributes a load to the caller's library by return
  address, and a call that arrives through an Interceptor trampoline is
  attributed to `(unknown)`, so it loses the caller's namespace. In run
  47985048404 that made libEGL's vendor driver load fail, which showed up far
  away as `EGL_NOT_INITIALIZED` and a `SIGABRT` in RenderThread. The agent uses
  `System.loadLibrary` instead.
- `Interceptor.replace` needs the JS side to keep a reference to the
  `NativeCallback`. Without one it can be collected and the replaced stub jumps
  into freed memory.

## What a real detector would do differently

- Compare with `WIFSTOPPED`/`WIFSIGNALED` macros instead of the raw status word,
  and check `WTERMSIG` equals the expected signal, not just the number 11.
- Use `ptrace(PTRACE_SEIZE)` plus `PTRACE_O_TRACEEXIT` so a process that never
  reaches the traced syscall is visible, and verify the tracer is the process it
  expects (`/proc/<pid>/status` `TracerPid`).
- Check the *content* of the PLT and GOT entries, or hash `libc`'s first bytes,
  so a replaced stub is caught.
- Read `/proc/self/maps` and `/proc/self/task/*/status` for injected agents,
  rather than relying only on a single tracer probe.
- Keep the check out of the same process: an external watchdog or server-side
  attestation cannot be silenced by hooking the process that runs it.

## Reading the evidence

- `evidence/control-runtime.txt`: the same agent with none of the above hooks.
  Expect the process to disappear, or never reach the form, with `TracerPid`
  showing the forked child attached to the app.
- `evidence/antidebug-runtime.txt`: expect `anti_debug() entered`, the fake
  `fork`, the monitor's `waitpid` returning status 11, `init()` returning with
  `g_initialized=1`, and the check then passing.
