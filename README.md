# android-crackme-lab

Training patch and dynamic test for **OWASP UnCrackable Level 2**, a purpose-built
crackme from the [OWASP Mobile Application Security Testing Guide](https://mas.owasp.org/MASTG/).
It exists to practise reverse engineering and a documented, minimal patch. It is
not a tool for breaking real apps, and nothing here touches a real application.

The original APK is OWASP's own training target, redistributed here unmodified for
reproducibility:

- source: https://github.com/OWASP/mas-crackmes (`Android/Level2/app/release/UnCrackable-Level2.apk`)
- size: 899,134 bytes
- sha256: `0e154f2acb99c88795849117ea178ad2d63cf1b608525b21973cd498e9a5d1a0`

`FINDINGS.md` is the static analysis: package structure, DEX call graph, the native
check, the anti-debug, and every patch point with its offset.

## What the app checks

| check | where | effect |
| --- | --- | --- |
| root (`su` in `$PATH`, `test-keys`, SuperSU paths) | `sg.vantagepoint.a.b` | "Root detected!" dialog, `System.exit(0)` on OK |
| app is debuggable | `sg.vantagepoint.a.a` | "App is debuggable!" dialog, exit on OK |
| Java debugger attached | `MainActivity$2` | "Debugger detected!" dialog (no exit) |
| native anti-debug (`fork` + `ptrace` the parent, monitor thread) | `libfoo.so` `init()` | process dies if the ptrace dance fails |
| the secret itself | `libfoo.so` `CodeCheck.bar(byte[])` | `GetArrayLength == 23`, then `strncmp` against a 23-byte value split between `.rodata` and instruction immediates |

## What the patch changes

`patch.py` does two independent things, and every write is checked against the
original bytes first, so a wrong offset aborts instead of corrupting a library.

**Java side (`patch.py smali`)** - four methods replaced with `const/4 v0, 0x0; return v0`:

| method | becomes |
| --- | --- |
| `Lsg/vantagepoint/a/b;->a()Z` | false (no `su` on `$PATH`) |
| `Lsg/vantagepoint/a/b;->b()Z` | false (no `test-keys`) |
| `Lsg/vantagepoint/a/b;->c()Z` | false (no SuperSU files) |
| `Lsg/vantagepoint/a/a;->a(Landroid/content/Context;)Z` | false (not debuggable) |

**Native side (`patch.py native`)** - one instruction per ABI, in `bar()`, so any
23-byte input is accepted:

| ABI | offset | original | patched | meaning |
| --- | --- | --- | --- | --- |
| arm64-v8a | `0xe4c` | `60 01 00 34` | `0b 00 00 14` | `cbz w0,#0xe78` -> `b #0xe78` |
| x86_64 | `0x1168` | `74` | `eb` | `je 0x1186` -> `jmp 0x1186` |
| x86 | `0x1091` | `74` | `eb` | `je 0x10a5` -> `jmp 0x10a5` |
| armeabi-v7a | - | - | - | not patched; the test emulator runs x86_64 |

## What the workflow does

`.github/workflows/lab.yml`, on `ubuntu-latest`, triggered by a push to `main` or
`workflow_dispatch`:

1. enables KVM (`/dev/kvm` udev rule + `udevadm trigger`);
2. installs build-tools and apktool;
3. verifies the pristine APK sha256;
4. decodes with `apktool d -r`, stubs the four Java methods, rebuilds;
5. signs with a throwaway keystore (`apksigner`), producing `out/dex-only.apk`;
6. patches the native `bar()` on top of that, zipaligns and signs again, producing `out/patched.apk`;
7. prints the exact bytes that differ from the original (`evidence/diff.txt`);
8. boots an API 30 `google_apis` x86_64 emulator with hardware acceleration and runs `drive.py`;
9. uploads `evidence/` as a build artifact.

## The three cases (this is the actual test)

`drive.py` installs and drives three builds in one emulator session, typing the same
23-character wrong input (`wrongwrongwrongwrongwro`) into each:

| case | build | expected | why it matters |
| --- | --- | --- | --- |
| 01 | original | blocked by the root check | shows the emulator image trips `test-keys`, so the dex stubs are necessary |
| 02 | `dex-only.apk` | input **rejected** | control: with the Java checks stubbed but the native check intact, the wrong input still fails |
| 03 | `patched.apk` | **"Success! This is the correct secret."** | the native patch is what makes it pass |

Case 02 is the point: it proves the pass in case 03 comes from the native patch and
not from something the dex stubs did. Each case leaves a screenshot and a logcat
dump in `evidence/`.

The job fails if case 03 does not reach the success dialog.

## Run it locally

```bash
sha256sum UnCrackable-Level2.apk     # must match the hash above
BT=$ANDROID_HOME/build-tools/34.0.0

java -jar apktool_2.11.1.jar d -r -f UnCrackable-Level2.apk -o work
python3 patch.py smali work
java -jar apktool_2.11.1.jar b work -o out/dex-only-unsigned.apk
$BT/zipalign -p -f 4 out/dex-only-unsigned.apk out/dex-only-aligned.apk
$BT/apksigner sign --ks lab.keystore --out out/dex-only.apk out/dex-only-aligned.apk

python3 patch.py native out/dex-only.apk out/patched-unsigned.apk
$BT/zipalign -p -f 4 out/patched-unsigned.apk out/patched-aligned.apk
$BT/apksigner sign --ks lab.keystore --out out/patched.apk out/patched-aligned.apk

adb install -r -d out/patched.apk
adb shell am start -n owasp.mstg.uncrackable2/sg.vantagepoint.uncrackable2.MainActivity
```

Then type any 23 characters and press the button.

## Dynamic analysis with Frida

`frida/` holds an instrumentation agent for the **original** APK: no repacking,
hooks installed at runtime, then the app's own root, anti-debug and native
secret checks observed while it runs. See [`frida/README.md`](frida/README.md)
for what it hooks and why it has to be compiled first.

```sh
npm ci && npm run build      # frida-compile -> frida/observe.bundle.js
python3 frida/test.py        # spawns the original APK under the agent
```

Frida 17 no longer ships the Java bridge inside GumJS, so the agent imports
`frida-java-bridge` and is bundled with `frida-compile`. Loading `observe.js`
directly fails with `ReferenceError: 'Java' is not defined`.

## Notes

- The APK is re-signed, so the signature differs from OWASP's. Nothing in the app
  checks its own signature.
- The 115 unreachable byte-constant functions described in `FINDINGS.md` are left
  alone; they encode the same secret in the obfuscated variant of the check.
- Requires an emulator or device with KVM for the dynamic part. Without hardware
  acceleration the x86_64 image is too slow to be usable.
