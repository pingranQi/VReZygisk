#!/usr/bin/env python3
"""Create and validate deterministic ReZygisk ZIP archives."""

from __future__ import annotations

import argparse
import stat
import sys
import zipfile
from pathlib import Path, PurePosixPath

REQUIRED = {
    "module.prop",
    "customize.sh",
    "post-fs-data.sh",
    "service.sh",
    "uninstall.sh",
    "verify.sh",
    "rezygisk.sh",
    "sepolicy.rule",
    "bin/arm64-v8a/zygiskd",
    "lib/arm64-v8a/libzygisk.so",
    "lib/arm64-v8a/libzygisk_ptrace.so",
    "zygisk/arm64-v8a.so",
    "treat_wheel/state",
    "META-INF/com/google/android/update-binary",
    "META-INF/com/google/android/updater-script",
}
EXECUTABLES = {"bin/arm64-v8a/zygiskd"}


def _safe_name(name: str) -> None:
    path = PurePosixPath(name)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError(f"unsafe archive path: {name!r}")
    if "\\" in name or "\x00" in name:
        raise ValueError(f"invalid archive path: {name!r}")


def _files(root: Path):
    if not root.is_dir():
        raise ValueError(f"module staging directory does not exist: {root}")
    result = []
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"symlinks are not allowed in release packages: {path}")
        if not path.is_file():
            continue
        name = path.relative_to(root).as_posix()
        _safe_name(name)
        result.append((name, path))
    result.sort(key=lambda item: item[0].encode("utf-8"))
    if not result:
        raise ValueError("refusing to package an empty module directory")
    return result


def verify_archive(archive: Path) -> None:
    with zipfile.ZipFile(archive, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise ValueError(f"CRC validation failed for {bad}")
        infos = zf.infolist()
        names = [item.filename for item in infos]
        if len(names) != len(set(names)):
            raise ValueError("archive contains duplicate paths")
        for info in infos:
            _safe_name(info.filename)
            mode = (info.external_attr >> 16) & 0xFFFF
            file_type = stat.S_IFMT(mode)
            if file_type == stat.S_IFLNK:
                raise ValueError(f"archive contains a symbolic link: {info.filename}")
            if file_type not in (0, stat.S_IFREG):
                raise ValueError(f"archive contains a non-regular entry: {info.filename}")
        missing = REQUIRED.difference(names)
        if missing:
            raise ValueError("archive is missing required files: " + ", ".join(sorted(missing)))
        forbidden = [
            name for name in names
            if name.endswith((".o", ".a", ".c", ".h", ".cpp"))
            or "/.git/" in name or name.startswith(".git/")
        ]
        if forbidden:
            raise ValueError("development files leaked into archive: " + ", ".join(forbidden))
        for name in EXECUTABLES.intersection(names):
            info = zf.getinfo(name)
            mode = (info.external_attr >> 16) & 0xFFFF
            if not mode & stat.S_IXUSR:
                raise ValueError(f"executable bit missing from {name}")
        if any(name.startswith(("bin/armeabi-v7a/", "lib/armeabi-v7a/", "zygisk/armeabi-v7a.")) for name in names):
            raise ValueError("unexpected 32-bit ARM payload")
        if any(name.startswith(("bin/x86", "lib/x86", "zygisk/x86")) for name in names):
            raise ValueError("unexpected x86 payload")


def create_archive(root: Path, output: Path) -> None:
    entries = _files(root)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    # A fixed DOS timestamp makes identical inputs produce byte-identical ZIPs.
    timestamp = (1980, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(
        output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9, strict_timestamps=True
    ) as zf:
        for name, path in entries:
            source_mode = stat.S_IMODE(path.stat().st_mode)
            mode = source_mode if source_mode else 0o644
            info = zipfile.ZipInfo(name, date_time=timestamp)
            info.create_system = 3  # Unix attributes
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.flag_bits |= 0x800  # UTF-8 filenames
            with path.open("rb") as src, zf.open(info, "w", force_zip64=True) as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
    verify_archive(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, help="validate an existing module ZIP")
    parser.add_argument("module_dir", nargs="?", type=Path)
    parser.add_argument("output", nargs="?", type=Path)
    args = parser.parse_args()
    try:
        if args.verify:
            verify_archive(args.verify)
            print(f"Verified {args.verify} ({args.verify.stat().st_size} bytes)")
        else:
            if args.module_dir is None or args.output is None:
                parser.error("module_dir and output are required unless --verify is used")
            create_archive(args.module_dir, args.output)
            print(f"Packaged {args.output} ({args.output.stat().st_size} bytes)")
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"package error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
