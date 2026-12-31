#!/usr/bin/env python3
"""Check the built APK, including the local-only Simplified Chinese Windows image entry."""
import struct
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1]) as apk:
    names = apk.namelist()
    if len(names) != len(set(names)) or apk.testzip() is not None:
        sys.exit("Duplicate or corrupt entry in APK")
    for name in names:
        if name.lower().endswith((".esd", ".wim", ".iso", ".keystore", ".jks", ".p12")):
            sys.exit(f"Unexpected file in APK: {name}")

    libs = [f"lib/arm64-v8a/lib{n}.so" for n in ("pocketnt", "pntgpu", "pntsound", "pntsetup")]
    dlls = [f"assets/pnt{n}{arch}.dll" for n in ("d3d", "audio", "sxs", "ui", "gl") for arch in ("", "64", "32")]
    for name in ["AndroidManifest.xml", "resources.arsc", "classes.dex", "assets/pntshell.exe", *libs, *dlls]:
        if name not in names or not apk.getinfo(name).file_size:
            sys.exit(f"Missing or empty file in APK: {name}")

    dex = apk.read("classes.dex")
    for value in (b"Lcom/pocketnt/app/WindowsEsd;", b"26H2 (26300.10253)", struct.pack("<Q", 5842843118),
                  b"6e951a3afa31bf0c573f7564001806e93011fe4fd067e38aa493f259e6cfbe53"):
        if value not in dex:
            sys.exit(f"Missing local ESD data in classes.dex: {value!r}")
    print(f"[apk] {len(libs)} ARM64 libraries, pntshell.exe, {len(dlls)} DLLs and local ESD metadata verified")
