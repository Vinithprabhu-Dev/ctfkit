"""Find data hidden after a file's end marker, and embedded files inside it."""

import argparse
import struct

from . import output

from .magic import SIGNATURES


def end_of_file_offset(data: bytes) -> tuple[str, int] | None:
    """Return (format, offset where the real file ends) or None if not recognised."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        pos = 8
        while pos + 12 <= len(data):
            length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
            pos += 12 + length
            if ctype == b"IEND":
                return "PNG", pos
        return None
    if data[:3] == b"\xff\xd8\xff":
        idx = data.rfind(b"\xff\xd9")
        return ("JPEG", idx + 2) if idx != -1 else None
    if data[:6] in (b"GIF87a", b"GIF89a"):
        idx = data.rfind(b"\x3b")
        return ("GIF", idx + 1) if idx != -1 else None
    if data[:4] == b"PK\x03\x04":
        idx = data.rfind(b"PK\x05\x06")
        if idx == -1 or idx + 22 > len(data):
            return None
        (comment_len,) = struct.unpack("<H", data[idx + 20:idx + 22])
        return "ZIP", idx + 22 + comment_len
    if data[:5] == b"%PDF-":
        idx = data.rfind(b"%%EOF")
        return ("PDF", idx + 5) if idx != -1 else None
    return None


def find_appended(data: bytes) -> tuple[str, int, bytes] | None:
    """Return (format, end_offset, trailing_bytes) if extra bytes follow the file.

    Trailing whitespace is ignored because many tools add a final newline.
    """
    found = end_of_file_offset(data)
    if not found:
        return None
    fmt, end = found
    trailing = data[end:]
    if not trailing.strip():
        return None
    return fmt, end, trailing


def carve_signatures(data: bytes, skip_offset_zero: bool = True) -> list[tuple[int, str]]:
    """Find magic bytes anywhere in the data. Returns [(offset, description)].

    Only signatures that sit at offset 0 in their format are searched, and the
    short ones (MZ, #!, ID3) are skipped because they match by accident.
    """
    hits = []
    for sig, offset, name in SIGNATURES:
        if offset != 0 or len(sig) < 4:
            continue
        pos = data.find(sig)
        while pos != -1:
            if not (skip_offset_zero and pos == 0):
                hits.append((pos, name))
            pos = data.find(sig, pos + 1)
    return sorted(hits)


def _run(args: argparse.Namespace) -> int:
    with open(args.file, "rb") as handle:
        data = handle.read()
    found = find_appended(data)
    if args.json:
        output.dump({
            "format": (end_of_file_offset(data) or (None,))[0],
            "trailing_bytes": len(found[2]) if found else 0,
            "trailing_offset": found[1] if found else None,
            "embedded": [{"offset": o, "type": n} for o, n in carve_signatures(data)],
        })
        return 0
    if found:
        fmt, end, trailing = found
        print("%s file ends at 0x%x but %d more bytes follow" % (fmt, end, len(trailing)))
        preview = trailing[:48]
        print("trailing data starts: %r" % preview)
        if args.extract:
            with open(args.extract, "wb") as out:
                out.write(trailing)
            print("wrote %s" % args.extract)
    elif end_of_file_offset(data):
        print("no data after the end marker")
    else:
        print("unrecognised format, only scanning for embedded files")
    for offset, name in carve_signatures(data):
        print("embedded signature at 0x%x: %s" % (offset, name))
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("appended", help="detect data after the end of PNG, JPEG, GIF, ZIP or PDF files")
    p.add_argument("file")
    p.add_argument("-x", "--extract", metavar="OUT", help="write the trailing bytes to OUT")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
