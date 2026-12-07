# OWASP UnCrackable Level 2 — static analysis (step 1)

Training target: **UnCrackable-Level2.apk** from the OWASP MASTG crackme repo.
This pass is static only. No emulator, no Frida, no patched build.

Everything marked **[binary]** was read out of the APK, DEX or .so in this pass.
Everything marked **[inference]** is my reading of that code, not a runtime observation.
Everything marked **[cross-check]** comes from the public source in the same repo
(`Android/Level2/app/src/main/...`) and was used only to confirm a binary finding.

---

## 1. Provenance

The MASTG release page (`OWASP/mastg` releases, v1.6.0 → v2.0.0) ships only the
PDF/EPUB/checklist. The crackme APKs live in the repo that MASTG points to for
crackmes, `OWASP/mas-crackmes` (formerly `owasp-mstg/Crackmes`).

| item | value |
| --- | --- |
| download URL | `https://raw.githubusercontent.com/OWASP/mas-crackmes/master/Android/Level2/app/release/UnCrackable-Level2.apk` |
| browsable page | `https://github.com/OWASP/mas-crackmes/blob/master/Android/Level2/app/release/UnCrackable-Level2.apk` |
| repo HEAD at download | `d27a4857b79289cdd88fda423f519f8cd4c42db1` (2022-10-03) |
| size | 899,134 bytes |
| sha256 | `0e154f2acb99c88795849117ea178ad2d63cf1b608525b21973cd498e9a5d1a0` |
| git blob sha1 | `e5e34e127765112c7801b853ae6522d1996f1f51` — matches the blob id GitHub reports for that path, so the bytes are identical to the file in the repo |

Pinning: `https://raw.githubusercontent.com/OWASP/mas-crackmes/d27a4857b79289cdd88fda423f519f8cd4c42db1/Android/Level2/app/release/UnCrackable-Level2.apk`
is the same file with the commit fixed.

Signing (read from the APK):

- v1 (JAR) and v2 (APK Signing Block) present, **no v3**.
- Self-signed cert, `C=NL, L=Amsterdam, O=OWASP, OU=OMTG, CN=Jeroen Willemsen`.
- Cert sha256: `CBE68AB87D64341C3FC78119DC1229E8AA86F93FDB2C33AA61252FD491485B1D`

---

## 2. What is inside

Single DEX, no split APKs, no assets of interest.

| path | size | notes |
| --- | --- | --- |
| `classes.dex` | 719,560 | 625 classes, 5,459 strings. One DEX only |
| `lib/arm64-v8a/libfoo.so` | 14,216 | sha256 `43503ce918a2e82ab444c7cefa5506ad4cbb8dfc40b08d024ffad8ec25f572cb` |
| `lib/armeabi-v7a/libfoo.so` | 9,788 | sha256 `45f8a05ecebcd16d237b71b3dd472022b8013300661effc68411b744785c6cb5` |
| `lib/x86/libfoo.so` | 13,828 | sha256 `df2f528192fdf7ceaf2a3cd9d6ae0314cb245fb6921af33060f3e73ff628ece4` |
| `lib/x86_64/libfoo.so` | 14,480 | sha256 `955c3005ff68ff70bc7f5f87a21ae008545966cb75154f2080d0cdbd99783373` |
| `res/` | 393 files | AppCompat/support resources only |
| `META-INF/` | — | v1 signature + Gradle 3.1.4 metadata |

### AndroidManifest **[binary]**

```xml
<manifest package="owasp.mstg.uncrackable2" versionCode="1" versionName="1.0">
  <uses-sdk minSdkVersion="19" targetSdkVersion="28"/>
  <application theme=... label=... icon=... allowBackup="true" supportsRtl="true">
    <activity android:name="sg.vantagepoint.uncrackable2.MainActivity">
      <intent-filter> MAIN / LAUNCHER </intent-filter>
    </activity>
  </application>
</manifest>
```

- **Permissions: none.** The app requests nothing.
- **One component only**: `MainActivity`, launcher activity.
- **No `android:debuggable` attribute** → not debuggable in a release install.
  (The app *checks* the flag at runtime anyway; see §5.)
- `android:exported` is not declared. With `targetSdk=28` the launcher activity
  is exported by default, so `am start` / `monkey` can start it directly.
- No services, receivers, providers, no `usesCleartextTraffic`, no `networkSecurityConfig`.

---

## 3. DEX analysis

App code is 7 classes (everything else is `android.support.*`).

| class | role |
| --- | --- |
| `sg.vantagepoint.uncrackable2.MainActivity` | UI, runs the checks in `onCreate`, hosts `verify()` |
| `sg.vantagepoint.uncrackable2.CodeCheck` | thin Java wrapper, declares `private native boolean bar(byte[])` |
| `sg.vantagepoint.uncrackable2.MainActivity$1` | dialog OK listener → `System.exit(0)` |
| `sg.vantagepoint.uncrackable2.MainActivity$2` | `AsyncTask` that polls `Debug.isDebuggerConnected()` forever |
| `sg.vantagepoint.uncrackable2.MainActivity$3` | dialog dismiss listener for the "Nope/Success" box |
| `sg.vantagepoint.a.a` | debuggable-flag check |
| `sg.vantagepoint.a.b` | three root heuristics |

Native entry points declared in DEX **[binary]**:

- `Lsg/vantagepoint/uncrackable2/CodeCheck;->bar([B)Z` — `private native`
- `Lsg/vantagepoint/uncrackable2/MainActivity;->init()V` — `private native`

Library load site **[binary]** — one only, in `MainActivity.<clinit>`:

```
Lsg/vantagepoint/uncrackable2/MainActivity;.<clinit>()V  ->  Ljava/lang/System;.loadLibrary(Ljava/lang/String;)V   ("foo")
```

So `libfoo.so` is loaded the first time `MainActivity` is touched, before any
`onCreate`. There is no `System.load`, no `dlopen`, no second native library.

### Decompiled logic of the Java-side checks **[binary, decompiled from DEX]**

`sg.vantagepoint.a.b` (root):

```java
a()  // walks $PATH, returns true if any <dir>/su exists
b()  // true if Build.TAGS contains "test-keys"
c()  // true if /system/app/Superuser.apk or /dev/com.koushikdutta.superuser.daemon/ exists
```

`sg.vantagepoint.a.a` (debuggable):

```java
a(Context c) { return (c.getApplicationContext().getApplicationInfo().flags & 2) != 0; }  // FLAG_DEBUGGABLE
```

`MainActivity.onCreate`:

```java
this.init();                                   // native: starts the anti-debug
if (b.a() || b.b() || b.c()) this.a("Root detected!");        // dialog -> System.exit(0)
if (a.a(getApplicationContext())) this.a("App is debuggable!");
new MainActivity$2(this).execute(new Void[3]); // debugger poll
this.m = new CodeCheck();
super.onCreate(...); setContentView(...);
```

`MainActivity.verify(View)`:

```java
String s = ((EditText) findViewById(...)).getText().toString();
if (!this.m.a(s)) { title = "Nope..."; msg = "That's not it. Try again."; }
else              { title = "Success!"; msg = "This is the correct secret."; }
```

`CodeCheck.a(String)` is a one-liner: `return this.bar(s.getBytes());`

`MainActivity$2.doInBackground`:

```java
while (!Debug.isDebuggerConnected()) SystemClock.sleep(100);
return null;   // then onPostExecute -> dialog "Debugger detected!"
```

Note **[inference, from the bytecode]**: the debugger dialog does **not** exit by
itself. Only the root/debuggable dialog's listener (`MainActivity$1`) calls
`System.exit(0)`. The debugger box is dismissable and the app keeps running.

---

## 4. Native library, static

All four ABIs are the same program. Same two JNI exports, same imports, same
23-byte comparison, same anti-debug.

### Exports and imports **[binary]**

| ABI | `Java_..._CodeCheck_bar` | `Java_..._MainActivity_init` | `JNI_OnLoad` |
| --- | --- | --- | --- |
| arm64-v8a | 0xd9c, 232 B | 0xd7c, 32 B | none |
| armeabi-v7a | 0xabd (thumb), 188 B | 0xaa5 (thumb), 24 B | none |
| x86 | 0xfe0, 206 B | 0xfb0, 40 B | none |
| x86_64 | 0x10e0, 175 B | 0x10d0, 15 B | none |

Imports (`NEEDED libm, libdl, libc`) that matter:
`ptrace, fork, getppid, waitpid, pthread_create, pthread_exit, strncmp, _exit,
__cxa_atexit, __cxa_finalize, __stack_chk_fail`.

No `JNI_OnLoad`, no `.init_array` (the only `.fini_array` entry is the C++
`__cxa_finalize` thunk at 0x890). Nothing runs at load time; everything hangs off
the two JNI calls. That matters for hooking later: there is no load-time gate to
race.

### `bar()` — the actual secret check, arm64 **[binary]**

```
0xd9c  sub sp, sp, #0x50 ; save x19-x22, x29/lr ; stack canary from tpidr_el0
0xdc4  adrp x8, #0x13000
0xdc8  ldrb w8, [x8, #0xc]        ; g_initialized (bss+4)
0xdcc  cmp  w8, #1
0xdd0  b.ne 0xe50                 ; not initialized -> return false
0xdd4  adrp x8, #0
0xdd8  ldr  q0, [x8, #0xe90]      ; 16 bytes from .rodata
0xddc  mov  w8, #0x6568 ; movk w8, #0x6620, lsl #16   ; "he f"
0xde4  mov  w9, #0x7369                               ; "is"
0xde8  mov  w10, #0x68                                ; "h"
0xdec  stp  xzr, xzr, [sp] ; str xzr, [sp,#0x10]      ; zero 24 bytes on stack
0xdf4  str  q0, [sp]                                  ; .rodata bytes -> sp+0
0xdf8  str  w8, [sp, #0x10]                           ; -> sp+16
0xdfc  strh w9, [sp, #0x14]                           ; -> sp+20
0xe00  strb w10,[sp, #0x16]                           ; -> sp+22
0xe04  ldr  x8, [x20]                                 ; JNIEnv vtable
0xe18  blr  x8+0x5c0                                  ; GetByteArrayElements(env, array, NULL)
0xe2c  blr  x8+0x558                                  ; GetArrayLength(env, array)
0xe34  cmp  w0, #0x17                                 ; length must be 23
0xe38  b.ne 0xe50                                     ; else return false
0xe48  bl   0x810                                     ; strncmp(input, expected, 23)
0xe4c  cbz  w0, 0xe78                                 ; == 0 -> return true
0xe50  mov  w0, wzr  ... ret                          ; false
0xe78  mov  w0, #1   ... ret                          ; true
```

`.rodata` at 0xe90 is exactly 16 bytes: `54 68 61 6e 6b 73 20 66 6f 72 20 61 6c 6c 20 74`
("Thanks for all t"). The other 7 bytes are built from immediates on the stack.
23 bytes total = `0x17`.

So the check is: **length must be exactly 23, then `strncmp` of 23 bytes** against
a string that is half in `.rodata` and half in instruction immediates. No hashing,
no per-character loop, no key derivation.

The other ABIs implement the same thing:

- **x86_64** (0x10e0): same flow, `movaps xmm0,[rip+0x7a]` loads the 16 `.rodata`
  bytes, then `mov dword [rsp+0x10],0x66206568`, `mov word [rsp+0x14],0x7369`,
  `mov byte [rsp+0x16],0x68`; length check `cmp eax,0x17`; `call strncmp@plt`.
- **x86** (0xfe0): builds the whole 23-byte string from immediates on the stack
  (no `.rodata` use), same `cmp eax,0x17` + `strncmp`.
- **armeabi-v7a** (thumb, 0xabc): same, string assembled with `movw`/`movt`.

**[inference]** The compiler split a single C string literal across `.rodata` and
immediate stores; the split points are an artifact of codegen, not of intent.
There is no obfuscation of the expected value at this site.

### `init()` and the anti-debug **[binary]**

`MainActivity.init()` is 4 instructions plus a call:

```
0xd7c  stp x29,x30,[sp,#-0x10]!
0xd80  mov x29, sp
0xd84  bl  0x908                  ; anti_debug()
0xd88  adrp x8, #0x13000
0xd8c  mov w9, #1
0xd90  strb w9, [x8, #0xc]        ; g_initialized = 1
0xd98  ret
```

The helper at 0x908 (arm64; PLT mapping verified by resolving every stub through
`.rela.plt`, not assumed):

```
0x924  bl  fork@plt                      ; child_pid = fork()
0x928  str w0, [0x13008]                 ; global child_pid
0x930  cbz w0, 0x950                     ; child -> 0x950
0x934  pthread_create(&t, NULL, 0x8cc, NULL)   ; parent -> monitor thread
0x94c  b   epilogue
0x950  bl  getppid@plt                   ; child:
0x958  ptrace(PTRACE_ATTACH(16), ppid, NULL, NULL)
0x96c  cbnz x0, epilogue                 ; attach failed -> give up quietly
0x970  waitpid(ppid, &status, 0)
0x980  ptrace(PTRACE_CONT(7), ppid, NULL, NULL)
0x994  waitpid(ppid, &status, 0)
0x9a4  cbz  w0, epilogue
0x9a8  if WIFSTOPPED(status) -> loop back to 0x980
0x9b8  _exit(0)
```

Monitor thread at 0x8cc:

```
0x8d8  ldr w0, [0x13008]                 ; child_pid
0x8e8  waitpid(child_pid, &status, 0)
0x8f0  cmp status, #11                   ; 11 = SIGSEGV
0x8f4  b.ne 0x900
0x8f8  pthread_exit(NULL)                ; parent died by SIGSEGV -> normal
0x900  _exit(0)                          ; anything else -> kill the app
```

**[cross-check]** This is the `anti_debug()` / `monitor_pid()` pair in the public
`foo.cpp` of the same repo, and the instruction sequence matches it branch for
branch. The parent process forks a child that `PTRACE_ATTACH`es the app; the app
also waits on the child. Practical effect: a debugger or tracer attached to the
app gets in the way of this dance and the process dies instead of being
debuggable. It is a two-process mutual-watch, not a single `ptrace(TRACEME)`.

### Dead code that encodes the same secret **[binary]**

`.text` 0x9e4 → 0xd74 holds **115 tiny functions**, each `mov w0,#imm ; ret`,
8 bytes apart, none of them exported, and nothing in the file references them:

- no `bl` in `.text` targets any of them (all `bl` targets are PLT stubs plus 0x908);
- no `adrp`/`add` pair produces an address in that range;
- `.rodata` is 16 bytes and `.data` is 8, so there is no table that could hold them.

They are leftovers of the obfuscated variant of the check, where the expected
string was produced by chained XOR helpers (`sub_N_0..4` in the public source).
Every 5th function (the `sub_N_4` of each group of five) returns one character of
the same 23-byte string; the other four are the XOR chain that folded into it.
**[inference]** The shipped `bar()` does not call them: this build uses the
literal path, so they are unreachable. Worth knowing because a dynamic session
that dumps `libfoo.so` symbols will see them and they look like a second check.

Their constants do **not** match the current public `foo.cpp` (e.g. first group
folds to 0x54 in the APK; the current source's `sub_0_4` folds to 0x5c), so this
APK was built from an earlier revision of that file.

---

## 5. Checks the app performs

| # | check | where | mechanism | effect when triggered |
| --- | --- | --- | --- | --- |
| 1 | root: `su` in `$PATH` | `sg.vantagepoint.a.b.a()` | `File(dir,"su").exists()` over `$PATH` | "Root detected!" dialog → `System.exit(0)` on OK |
| 2 | root: build tags | `sg.vantagepoint.a.b.b()` | `Build.TAGS.contains("test-keys")` | same |
| 3 | root: SuperSU artifacts | `sg.vantagepoint.a.b.c()` | `/system/app/Superuser.apk`, `/dev/com.koushikdutta.superuser.daemon/` | same |
| 4 | debuggable app | `sg.vantagepoint.a.a.a(ctx)` | `ApplicationInfo.flags & FLAG_DEBUGGABLE` | "App is debuggable!" dialog → `System.exit(0)` on OK |
| 5 | Java debugger attached | `MainActivity$2` (AsyncTask) | loops on `Debug.isDebuggerConnected()` every 100 ms | "Debugger detected!" dialog; app keeps running |
| 6 | native anti-debug | `libfoo.so` `init()` → 0x908 | `fork` + `PTRACE_ATTACH` the parent, monitor thread + `waitpid`, `_exit(0)` on unexpected status | process dies (no dialog) |

No signature/tamper check, no emulator detection, no Frida/Xposed string scan,
no integrity self-hash, no SafetyNet. Those are **absent** in both DEX and the
four `.so` files — that is a positive finding, not a gap.

---

## 6. Verification flow, end to end

1. Launcher starts `MainActivity` → class init → `System.loadLibrary("foo")`.
2. `onCreate` → `init()` → `anti_debug()` forks; the child attaches to the app
   with `PTRACE_ATTACH`, the parent spawns the monitor thread. `g_initialized = 1`.
3. `onCreate` → root heuristics (1-3). Any hit shows the "Root detected!" dialog;
   tapping OK calls `System.exit(0)`.
4. `onCreate` → debuggable check (4). Same dialog/exit.
5. `onCreate` → `AsyncTask` starts polling `Debug.isDebuggerConnected()` (5);
   on detection it posts the "Debugger detected!" dialog.
6. User types a string and taps the button → `verify()` → `CodeCheck.a(s)` →
   `s.getBytes()` → `bar(byte[])`.
7. `bar`: if `g_initialized != 1` → false. Else build the 23-byte expected value,
   `GetByteArrayElements` + `GetArrayLength`, require length 23, `strncmp`.
8. `verify()` maps the boolean to "Success! / This is the correct secret." or
   "Nope... / That's not it. Try again."

So the accepted value is a plain 23-character ASCII string compared with
`strncmp`, and the only things standing between the user and that comparison are
the two dialogs and the native anti-debug.

---

## 7. Candidate patch points for the training patch

Offsets below are **file offsets in this exact APK/sha256**; `.text` vaddr equals
file offset in all four libs. Re-derive them if you patch a different build.

### Java / DEX (smali) — easiest, and the ones I would do first

| # | target | patch | why |
| --- | --- | --- | --- |
| J1 | `Lsg/vantagepoint/a/b;->a()Z`, `b()Z`, `c()Z` | replace body with `const/4 v0, 0x0` / `return v0` | disables all three root heuristics |
| J2 | `Lsg/vantagepoint/a/a;->a(Landroid/content/Context;)Z` | `const/4 v0, 0x0` / `return v0` | disables the debuggable check |
| J3 | `Lsg/vantagepoint/uncrackable2/CodeCheck;->a(Ljava/lang/String;)Z` | `const/4 v0, 0x1` / `return v0` | **any input passes**; bypasses `bar` entirely, no native patch needed |
| J4 | `MainActivity$2;->a([Ljava/lang/Void;)Ljava/lang/String;` | return `null` immediately | no debugger polling, no dialog |
| J5 | `MainActivity;->onCreate(Landroid/os/Bundle;)V` | nop the two `if` branches before the `a(String)` calls | alternative to J1/J2, keeps the helper classes intact |

J3 is the one that "solves" the crackme. J1/J2 are the ones that make the app
runnable on a rooted or debuggable device without it killing itself.

### Native — needed if you want to run under Frida or a debugger

| # | file | offset | original | patch | effect |
| --- | --- | --- | --- | --- | --- |
| N1 | arm64 `libfoo.so` | 0xd84 | `bl #0x908` → `E1 FE FF 97` | `nop` → `1F 20 03 D5` | `init()` no longer forks/attaches; anti-debug gone |
| N2 | arm64 | 0xdd0 | `b.ne #0xe50` → `01 04 00 54` | `nop` → `1F 20 03 D5` | `bar` stops requiring `g_initialized` |
| N3 | arm64 | 0xe4c | `cbz w0, #0xe78` → `60 01 00 34` | `b #0xe78` → `0B 00 00 14` | `bar` returns true for any 23-byte input |
| N4 | x86_64 | 0x10d1 | `call 0x8a0` → `E8 CA F7 FF FF` | five `90` | same as N1 |
| N5 | x86_64 | 0x1168 | `74` (je) | `EB` (jmp) | same as N3 |
| N6 | x86 | 0x1091 | `74` (je) | `EB` (jmp) | same as N3 |
| N7 | armeabi-v7a | 0xadc | `bne` (thumb, `36 D1`) | `nop` → `BF 00` | same as N2 |

Sanity check on N3/N5: the branch that leads to `mov w0,#1` is the "strncmp == 0"
branch, so forcing it unconditionally makes every input succeed — that is a
training patch, not a fix.

Notes:

- If you patch N1/N4 but not N2, the app still needs `init()` to run so the flag
  gets set; patching only the `bl` keeps that, which is what you want.
- If you patch J3 only, the native library still runs its anti-debug from
  `onCreate`; on a device with a debugger attached the process may still die.
- Rebuilding: the APK is signed with a v1+v2 self-signed cert, so a repackaged
  APK must be re-signed (any debug keystore is fine) before install.

---

## 8. Verified vs inferred vs not determined

**Verified from the binary**

- Package, version, SDK levels, zero permissions, single activity, no
  `debuggable` attribute, v1+v2 signing, cert subject and fingerprint.
- One DEX, 625 classes; the 7 app classes and their exact method lists; the single
  `loadLibrary("foo")` in `<clinit>`; both native declarations.
- All four `.so` files: exports, imports, absence of `JNI_OnLoad`/`.init_array`.
- The 23-byte length check and `strncmp` in `bar` in all four ABIs, with the
  expected bytes as they sit in `.rodata` and in the immediates.
- The fork/`PTRACE_ATTACH`/`waitpid`/monitor-thread structure of the anti-debug,
  including the `SIGSEGV == 11` branch, with the PLT-to-symbol mapping resolved
  through `.rela.plt` rather than assumed.
- The 115 byte-constant functions exist and are unreferenced.

**Inference (stated as such above)**

- That the 115 functions are dead in this build (no reference found, but a static
  reference scan is not proof of no runtime reachability).
- That the `.rodata`/immediate split in `bar` is codegen, not deliberate hiding.
- That the debugger dialog is cosmetic (from the listener bytecode, not observed).

**Not determined statically**

- Real device behaviour of the anti-debug: whether the child actually segfaults as
  the source comment claims, and what a tracer sees. Needs a device.
- Whether ART on a modern Android version enforces anything extra for
  `targetSdk=28` at install/launch (the activity's implicit `exported=true`).
- Runtime values in `res/` (labels/strings) — not needed for the check flow.
- Whether the app behaves differently on a rooted device beyond the dialog, e.g.
  anything in `onCreate` after `System.exit(0)` is queued — not observable statically.

**Environment note for the next step**

Dynamic work needs a device or an emulator with KVM. A plain `x86_64` AVD without
KVM runs under TCG and is far too slow to be useful for instrumented work; an
`arm64` image on an x86 host needs full emulation and is slower still. Plan the
dynamic step around a machine that exposes `/dev/kvm`.

---

## 9. Commands, in order, to reproduce this

```bash
# 1. download + pin
mkdir -p /downloads/uncrackable2 && cd /downloads/uncrackable2
curl -sSL -o UnCrackable-Level2.apk \
  https://raw.githubusercontent.com/OWASP/mas-crackmes/master/Android/Level2/app/release/UnCrackable-Level2.apk
sha256sum UnCrackable-Level2.apk

# 2. unpack
unzip -o UnCrackable-Level2.apk -d apk

# 3. manifest + signing (androguard)
pip3 install androguard capstone
python3 - <<'PY'
from androguard.core.apk import APK
from androguard.core.axml import AXMLPrinter
ap = APK('UnCrackable-Level2.apk')
print(ap.get_package(), ap.get_min_sdk_version(), ap.get_target_sdk_version())
print('perms', ap.get_permissions())
print('v1/v2/v3', ap.is_signed_v1(), ap.is_signed_v2(), ap.is_signed_v3())
print(AXMLPrinter(ap.get_file('AndroidManifest.xml')).get_xml().decode())
for c in ap.get_certificates():
    print(c.subject.rfc4514_string(), c.sha256_fingerprint)
PY

# 4. dex structure, native declarations, xrefs to bar/loadLibrary
python3 - <<'PY'
import logging; logging.disable(logging.CRITICAL)
from androguard.misc import AnalyzeAPK
a, d, dx = AnalyzeAPK('UnCrackable-Level2.apk')
for c in d[0].get_classes():
    if 'vantagepoint' in c.get_name():
        print(c.get_name(), c.get_superclassname())
        for m in c.get_methods():
            print('   ', m.get_access_flags_string(), m.get_name(), m.get_descriptor())
for mx in dx.get_methods():
    for _, callee, _ in mx.get_xref_to():
        t = f"{callee.class_name}.{callee.name}{callee.descriptor}"
        if ('CodeCheck' in t and 'bar' in t) or (callee.name == 'loadLibrary'):
            print(mx.class_name, mx.name, '->', t)
PY

# 5. decompile the app classes to Java
androguard decompile -i UnCrackable-Level2.apk -o out -l 'Lsg/vantagepoint/.*'
cat out/sg/vantagepoint/uncrackable2/MainActivity.java

# 6. ELF surface
for abi in arm64-v8a armeabi-v7a x86 x86_64; do
  echo "== $abi"; readelf -h  apk/lib/$abi/libfoo.so | egrep 'Class|Machine'
  readelf -dW apk/lib/$abi/libfoo.so | egrep 'NEEDED|SONAME'
  readelf -sW --dyn-syms apk/lib/$abi/libfoo.so | awk '$4=="FUNC"{print $8, $3}'
done

# 7. disassemble the two JNI functions (capstone)
#    companion scripts shipped next to this file in /downloads/uncrackable2/tools/
cp /downloads/uncrackable2/tools/*.py .
python3 native.py arm64-v8a Java_sg_vantagepoint_uncrackable2_CodeCheck_bar
python3 native.py arm64-v8a Java_sg_vantagepoint_uncrackable2_MainActivity_init
python3 native.py x86_64  Java_sg_vantagepoint_uncrackable2_CodeCheck_bar
python3 dex3.py      # app classes, native declarations, xrefs, strings of interest
python3 decomp.py    # (needs the androguard CLI route below instead, see step 5)
```

The disassembly in §4 came from `tools/elf.py` (a small `struct`-based ELF reader
that resolves vaddr→file offset, dynamic symbols, `.rela.plt` and the GOT slots
behind each `.plt` stub) plus capstone (`CS_ARCH_ARM64`/`CS_MODE_ARM`,
`CS_ARCH_ARM`/`CS_MODE_THUMB` for the v7a lib, `CS_ARCH_X86` 32/64).
`tools/native.py` is the driver: `python3 native.py <abi> <jni_symbol>`.
The `.plt` → symbol table in §4 was produced by matching each stub's `ldr x17`
GOT offset against `.rela.plt`, which is why the anti-debug calls are named
rather than guessed from call order.

---

## 10. Spoiler — the accepted value

<details>
<summary>Click only if you want the answer before doing the dynamic pass</summary>

`bar()` compares against 23 bytes: `.rodata` gives `Thanks for all t`, the
immediates give `he f` + `is` + `h`.

Accepted secret: **`Thanks for all the fish`** (23 chars, no trailing newline).

</details>
