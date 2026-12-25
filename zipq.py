#!/usr/bin/env python3
"""zipq - inspect a ZIP archive without extracting it.

Reports entry count, sizes, compression, duplicates, encrypted entries,
symlinks, and unsafe paths (the "zip-slip" pattern: absolute paths or
``..`` traversal that would escape the extraction directory).  Nothing is
ever extracted, so pointing zipq at an untrusted archive is safe.

Standard library only.  Python 3.8+.
"""
import argparse
import json
import os
import stat
import sys
import zipfile
from collections import Counter

COMPRESSION_NAMES = {
    zipfile.ZIP_STORED: "stored",
    zipfile.ZIP_DEFLATED: "deflated",
    getattr(zipfile, "ZIP_BZIP2", 12): "bzip2",
    getattr(zipfile, "ZIP_LZMA", 14): "lzma",
}


def unsafe_reason(name):
    """Return why an entry name is unsafe to extract, or None if it is safe."""
    if not name:
        return "empty name"
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        return "absolute path"
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        return "windows drive path"
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if ".." in parts:
        return "parent-directory traversal (..)"
    if "\x00" in name:
        return "NUL byte in name"
    return None


def is_symlink(info):
    """True if the entry carries Unix symlink file-type bits."""
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode) if mode else False


def entry_dict(info):
    ratio = None
    if info.file_size:
        ratio = round(100.0 * (1.0 - info.compress_size / info.file_size), 1)
    return {
        "name": info.filename,
        "is_dir": info.is_dir(),
        "file_size": info.file_size,
        "compress_size": info.compress_size,
        "compression": COMPRESSION_NAMES.get(info.compress_type,
                                             "method-%d" % info.compress_type),
        "compression_saved_percent": ratio,
        "crc32": "%08x" % info.CRC,
        "modified": "%04d-%02d-%02d %02d:%02d:%02d" % info.date_time,
        "encrypted": bool(info.flag_bits & 0x1),
        "symlink": is_symlink(info),
        "unsafe": unsafe_reason(info.filename),
    }


def inspect_archive(path, verify=False):
    """Return a summary dict for the ZIP file at *path*."""
    with zipfile.ZipFile(path) as zf:
        entries = [entry_dict(info) for info in zf.infolist()]
        bad_crc_entry = zf.testzip() if verify else None
    names = Counter(e["name"] for e in entries)
    duplicates = sorted(n for n, c in names.items() if c > 1)
    extensions = Counter(
        os.path.splitext(e["name"])[1].lower() or "(none)"
        for e in entries if not e["is_dir"])
    files = [e for e in entries if not e["is_dir"]]
    return {
        "archive": os.path.basename(path),
        "entries": len(entries),
        "files": len(files),
        "directories": len(entries) - len(files),
        "total_file_size": sum(e["file_size"] for e in entries),
        "total_compress_size": sum(e["compress_size"] for e in entries),
        "largest": max(files, key=lambda e: e["file_size"], default=None),
        "extensions": dict(extensions.most_common()),
        "duplicates": duplicates,
        "unsafe": [e for e in entries if e["unsafe"]],
        "symlinks": [e["name"] for e in entries if e["symlink"]],
        "encrypted": [e["name"] for e in entries if e["encrypted"]],
        "verified": verify,
        "bad_crc_entry": bad_crc_entry,
        "items": entries,
    }


def problems(summary):
    """Human-readable list of issues that should fail a --check run."""
    found = []
    for e in summary["unsafe"]:
        found.append("unsafe path %r: %s" % (e["name"], e["unsafe"]))
    for name in summary["duplicates"]:
        found.append("duplicate entry %r" % name)
    for name in summary["symlinks"]:
        found.append("symlink entry %r" % name)
    for name in summary["encrypted"]:
        found.append("encrypted entry %r" % name)
    if summary["bad_crc_entry"]:
        found.append("CRC check failed for %r" % summary["bad_crc_entry"])
    return found


def format_summary(summary, list_entries=False):
    lines = [
        "%s: %d entries (%d files, %d directories)" % (
            summary["archive"], summary["entries"],
            summary["files"], summary["directories"]),
        "  uncompressed: %d bytes   compressed: %d bytes" % (
            summary["total_file_size"], summary["total_compress_size"]),
    ]
    if summary["largest"]:
        lines.append("  largest file: %s (%d bytes)" % (
            summary["largest"]["name"], summary["largest"]["file_size"]))
    if summary["extensions"]:
        lines.append("  extensions: " + ", ".join(
            "%s x%d" % kv for kv in summary["extensions"].items()))
    if list_entries:
        for e in summary["items"]:
            flag = "  UNSAFE: " + e["unsafe"] if e["unsafe"] else ""
            lines.append("  %10d  %10d  %-8s  %s%s" % (
                e["file_size"], e["compress_size"], e["compression"],
                e["name"], flag))
    issues = problems(summary)
    if issues:
        lines.append("  problems:")
        lines.extend("    - " + p for p in issues)
    else:
        lines.append("  no problems found")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="zipq", description="Inspect a ZIP archive without extracting it.")
    parser.add_argument("archive", help="path to a .zip file")
    parser.add_argument("-l", "--list", action="store_true",
                        help="list every entry")
    parser.add_argument("--verify", action="store_true",
                        help="read every entry and check its CRC32")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if unsafe/duplicate/symlink/encrypted "
                             "entries (or a bad CRC with --verify) are found")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args(argv)

    try:
        summary = inspect_archive(args.archive, verify=args.verify)
    except FileNotFoundError:
        print("zipq: no such file: %s" % args.archive, file=sys.stderr)
        return 2
    except zipfile.BadZipFile:
        print("zipq: not a ZIP file: %s" % args.archive, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(format_summary(summary, list_entries=args.list))
    if args.check and problems(summary):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
