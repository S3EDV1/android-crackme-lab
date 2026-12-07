#!/usr/bin/env python3
"""
Training patches for OWASP UnCrackable Level 2 (purpose-built crackme, OWASP MASTG).

Two independent operations, both byte-verified against the original APK:

  python3 patch.py smali  <decoded-apktool-dir>     # stub the Java-side checks
  python3 patch.py native <in.apk> <out.apk>        # patch the JNI check in libfoo.so

Nothing here is a generic tool; every offset is tied to the exact APK sha256 below.
"""

import hashlib
import io
import os
import re
import sys
import zipfile

ORIG_SHA256 = "0e154f2acb99c88795849117ea178ad2d63cf1b608525b21973cd498e9a5d1a0"
ORIG_SIZE = 899134

# --- native patches -------------------------------------------------------
# (path in apk, offset, expected bytes at offset, replacement, note)
NATIVE_PATCHES = [
    (
        "lib/arm64-v8a/libfoo.so", 0xE4C,
        bytes.fromhex("60010034"), bytes.fromhex("0b000014"),
        "bar(): 'cbz w0,#0xe78' -> 'b #0xe78'  (accepts any 23-byte input)",
    ),
    (
        "lib/x86_64/libfoo.so", 0x1168,
        bytes.fromhex("74"), bytes.fromhex("eb"),
        "bar(): 'je 0x1186' -> 'jmp 0x1186'  (accepts any 23-byte input)",
    ),
    (
        "lib/x86/libfoo.so", 0x1091,
        bytes.fromhex("74"), bytes.fromhex("eb"),
        "bar(): 'je 0x10a5' -> 'jmp 0x10a5'  (accepts any 23-byte input)",
    ),
]

# a few bytes before each patch, checked so a wrong offset can never silently corrupt the lib
NATIVE_CONTEXT = {
    ("lib/arm64-v8a/libfoo.so", 0xE4C): (0xE48, bytes.fromhex("72feff97")),   # 'bl strncmp'
    ("lib/x86_64/libfoo.so", 0x1168): (0x1166, bytes.fromhex("85c074")),     # test eax,eax ; je
    ("lib/x86/libfoo.so", 0x1091): (0x108F, bytes.fromhex("85c074")),        # test eax,eax ; je
}

# --- smali patches --------------------------------------------------------
# (file, method signature, replacement body lines)
SMALI_PATCHES = [
    ("sg/vantagepoint/a/b.smali", "a()Z",
     ["    .locals 1", "", "    const/4 v0, 0x0", "", "    return v0"]),
    ("sg/vantagepoint/a/b.smali", "b()Z",
     ["    .locals 1", "", "    const/4 v0, 0x0", "", "    return v0"]),
    ("sg/vantagepoint/a/b.smali", "c()Z",
     ["    .locals 1", "", "    const/4 v0, 0x0", "", "    return v0"]),
    ("sg/vantagepoint/a/a.smali", "a(Landroid/content/Context;)Z",
     ["    .locals 1", "", "    const/4 v0, 0x0", "", "    return v0"]),
]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def patch_native(src, dst):
    size = os.path.getsize(src)
    digest = sha256(src)
    print(f"input  {src}\n  size   {size}\n  sha256 {digest}")
    # build.sh verifies the pristine APK against ORIG_SHA256 before anything runs.
    # Here the guarantee that matters is per-patch: the original bytes must be
    # where we expect them, so a wrong offset aborts instead of corrupting a lib.

    blobs = {}
    with zipfile.ZipFile(src) as zin:
        for info in zin.infolist():
            data = zin.read(info.filename)
            for path, off, old, new, note in NATIVE_PATCHES:
                if info.filename != path:
                    continue
                ctx_off, ctx = NATIVE_CONTEXT[(path, off)]
                if data[ctx_off:ctx_off + len(ctx)] != ctx:
                    raise SystemExit(f"{path}: context mismatch at {ctx_off:#x}, wrong offset")
                if data[off:off + len(old)] != old:
                    raise SystemExit(f"{path}: expected {old.hex()} at {off:#x}, found "
                                     f"{data[off:off + len(old)].hex()}")
                patched = bytearray(data)
                patched[off:off + len(new)] = new
                print(f"patched {path} @ {off:#x}: {old.hex(' ')} -> {new.hex(' ')}   {note}")
                data = bytes(patched)
            blobs[info.filename] = (info, data)

    tmp = dst + ".tmp"
    with zipfile.ZipFile(tmp, "w") as zout:
        for name, (info, data) in blobs.items():
            zi = zipfile.ZipInfo(name, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.internal_attr = info.internal_attr
            zi.create_system = info.create_system
            zout.writestr(zi, data)
    os.replace(tmp, dst)
    print(f"wrote  {dst}\n  sha256 {sha256(dst)}")


def patch_smali(root):
    # apktool puts the disassembled code under <dir>/smali (or smali_classesN);
    # accept either the decoded project dir or the smali dir itself.
    if os.path.isdir(os.path.join(root, "smali")):
        root = os.path.join(root, "smali")
    for rel, sig, body in SMALI_PATCHES:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            raise SystemExit(f"missing {path}")
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()

        start = None
        for i, line in enumerate(lines):
            if line.startswith(".method ") and line.rstrip().endswith(sig):
                start = i
                break
        if start is None:
            raise SystemExit(f"{rel}: method {sig} not found")
        end = start
        while end < len(lines) and lines[end].strip() != ".end method":
            end += 1
        if end >= len(lines):
            raise SystemExit(f"{rel}: unterminated method {sig}")

        header = lines[start]
        new = [header] + body + [".end method"]
        removed = end - start + 1
        lines[start:end + 1] = new
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        print(f"patched {rel} :: {sig}  ({removed} lines -> {len(new)})  -> return false")


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    cmd = sys.argv[1]
    if cmd == "native":
        patch_native(sys.argv[2], sys.argv[3])
    elif cmd == "smali":
        patch_smali(sys.argv[2])
    else:
        raise SystemExit(f"unknown command {cmd}")


if __name__ == "__main__":
    main()
