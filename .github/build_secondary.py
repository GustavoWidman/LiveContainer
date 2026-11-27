#!/usr/bin/env python3
"""Package unsigned LiveContainer2/3 IPAs from the archived main app.

The generated app is intentionally unsigned: iLoader/AltStore is expected to
apply the device-specific signing and entitlements during installation.
"""

from __future__ import annotations

import os
import plistlib
import secrets
import shutil
import struct
import sys
import zipfile
from pathlib import Path


LC_UUID = 0x1B


def change_macho_uuid(path: Path) -> None:
    data = bytearray(path.read_bytes())
    if len(data) < 32:
        raise RuntimeError(f"Mach-O is too small: {path}")

    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0xFEEDFACF:
        raise RuntimeError(
            f"expected an arm64 Mach-O (0xfeedfacf), got 0x{magic:08x}: {path}"
        )

    ncmds = struct.unpack_from("<I", data, 16)[0]
    offset = 32
    for _ in range(ncmds):
        if offset + 8 > len(data):
            raise RuntimeError(f"truncated load commands: {path}")
        command, command_size = struct.unpack_from("<II", data, offset)
        if command_size < 8 or offset + command_size > len(data):
            raise RuntimeError(f"invalid load command in: {path}")
        if command == LC_UUID:
            if command_size < 24:
                raise RuntimeError(f"invalid LC_UUID command in: {path}")
            data[offset + 8 : offset + 24] = secrets.token_bytes(16)
            path.write_bytes(data)
            return
        offset += command_size

    raise RuntimeError(f"no LC_UUID load command found: {path}")


def set_first_url_scheme(info: dict, scheme: str) -> None:
    url_types = info.get("CFBundleURLTypes") or [{}]
    first = dict(url_types[0])
    first["CFBundleURLSchemes"] = [scheme]
    info["CFBundleURLTypes"] = [first]


def set_grey_icon(info: dict) -> None:
    info["CFBundleIconName"] = "AppIconGrey"
    for key, files in (
        ("CFBundleIcons", ["AppIconGrey60x60"]),
        ("CFBundleIcons~ipad", ["AppIconGrey60x60", "AppIconGrey76x76"]),
    ):
        primary = info.get(key, {}).get("CFBundlePrimaryIcon")
        if not isinstance(primary, dict):
            continue
        if "CFBundleIconName" in primary:
            primary["CFBundleIconName"] = "AppIconGrey"
        icon_files = list(primary.get("CFBundleIconFiles") or [])
        for index, name in enumerate(files):
            if index < len(icon_files):
                icon_files[index] = name
            else:
                icon_files.append(name)
        primary["CFBundleIconFiles"] = icon_files


def package_variant(source_app: Path, variant: str) -> Path:
    scheme = variant.lower()
    work = Path(f"secondary-{scheme}")
    if work.exists():
        shutil.rmtree(work)
    app = work / "Payload" / "App.app"
    shutil.copytree(source_app, app)

    info_path = app / "Info.plist"
    with info_path.open("rb") as f:
        info = plistlib.load(f)

    old_executable = info["CFBundleExecutable"]
    old_executable_path = app / old_executable
    new_executable_path = app / variant
    if not old_executable_path.is_file():
        raise RuntimeError(f"main executable not found: {old_executable_path}")

    info["CFBundleDisplayName"] = variant
    info["CFBundleName"] = variant
    info["CFBundleIdentifier"] = f"com.kdt.{variant}"
    info["CFBundleExecutable"] = variant
    set_grey_icon(info)
    set_first_url_scheme(info, scheme)
    info.pop("UTExportedTypeDeclarations", None)
    info.pop("INIntentsSupported", None)
    info.pop("NSUserActivityTypes", None)

    # Match LiveContainer's runtime-generated secondary IPA: secondary
    # instances do not carry the built-in SideStore or app extensions.
    for relative in (
        "PlugIns",
        "Frameworks/SideStoreSupport.framework",
        "Frameworks/SideStore.framework",
        "Frameworks/SideStoreApp.framework",
        "Intents.intentdefinition",
        "ViewApp.intentdefinition",
        "Metadata.appintents",
    ):
        target = app / relative
        if target.exists():
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink()

    change_macho_uuid(old_executable_path)
    old_executable_path.rename(new_executable_path)
    with info_path.open("wb") as f:
        plistlib.dump(info, f, fmt=plistlib.FMT_BINARY, sort_keys=False)

    output = Path(f"{variant}.ipa")
    if output.exists():
        output.unlink()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(work.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(work).as_posix())
    shutil.rmtree(work)
    return output


def main() -> int:
    if len(sys.argv) != 1:
        raise SystemExit("build_secondary.py takes no arguments")
    source_app = Path("Payload/LiveContainer.app")
    if not source_app.is_dir():
        raise SystemExit(f"missing source app: {source_app}")
    for variant in ("LiveContainer2", "LiveContainer3"):
        output = package_variant(source_app, variant)
        print(f"created {output} ({output.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
