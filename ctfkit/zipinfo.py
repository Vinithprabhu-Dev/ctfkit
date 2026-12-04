"""Inspect ZIP archives for hidden data: comments, extra fields and header mismatches."""

import argparse
import struct
from typing import Any

from . import output

LOCAL_SIG = b"PK\x03\x04"
CENTRAL_SIG = b"PK\x01\x02"
EOCD_SIG = b"PK\x05\x06"


def parse_eocd(data: bytes) -> dict[str, Any] | None:
    """Return the end-of-central-directory record as a dict, or None."""
    idx = data.rfind(EOCD_SIG)
    if idx == -1 or idx + 22 > len(data):
        return None
    (_, _, _, entries, total, cd_size, cd_offset, comment_len) = struct.unpack("<4sHHHHIIH", data[idx:idx + 22])
    return {"offset": idx, "entries": total, "cd_size": cd_size, "cd_offset": cd_offset,
            "comment": data[idx + 22:idx + 22 + comment_len],
            "trailing": data[idx + 22 + comment_len:]}


def parse_central(data: bytes, eocd: dict[str, Any]) -> list[dict[str, Any]]:
    """Return a list of central directory entries."""
    entries = []
    # Offsets are relative to where the archive starts, which moves if data was prepended.
    shift = eocd["offset"] - eocd["cd_size"] - eocd["cd_offset"]
    pos = eocd["cd_offset"] + max(shift, 0)
    for _ in range(eocd["entries"]):
        if data[pos:pos + 4] != CENTRAL_SIG:
            raise ValueError("central directory entry expected at offset %d" % pos)
        (_, _, _, flags, method, _, _, crc, csize, usize, nlen, elen, clen,
         _, _, _, local_off) = struct.unpack("<4sHHHHHHIIIHHHHHII", data[pos:pos + 46])
        name = data[pos + 46:pos + 46 + nlen].decode("cp437", errors="replace")
        extra = data[pos + 46 + nlen:pos + 46 + nlen + elen]
        comment = data[pos + 46 + nlen + elen:pos + 46 + nlen + elen + clen]
        entries.append({"name": name, "flags": flags, "method": method, "crc": crc,
                        "compressed": csize, "size": usize, "extra": extra,
                        "comment": comment, "local_offset": local_off + max(shift, 0)})
        pos += 46 + nlen + elen + clen
    return entries


def local_name(data: bytes, offset: int) -> str | None:
    """File name stored in the local header at `offset`, or None if the header is missing."""
    if data[offset:offset + 4] != LOCAL_SIG:
        return None
    nlen = struct.unpack("<H", data[offset + 26:offset + 28])[0]
    return data[offset + 30:offset + 30 + nlen].decode("cp437", errors="replace")


def inspect(data: bytes) -> list[str]:
    """Return a list of human-readable findings about the archive."""
    eocd = parse_eocd(data)
    if eocd is None:
        raise ValueError("no end-of-central-directory record, not a ZIP file")
    findings = []
    if eocd["comment"]:
        findings.append("archive comment: %r" % eocd["comment"][:80])
    if eocd["trailing"].strip():
        findings.append("%d bytes after the end of the archive" % len(eocd["trailing"]))
    if data[:4] != LOCAL_SIG:
        findings.append("data before the first local header: archive does not start at offset 0")
    for entry in parse_central(data, eocd):
        name = entry["name"]
        if entry["flags"] & 1:
            findings.append("%s: encrypted" % name)
        if entry["comment"]:
            findings.append("%s: file comment %r" % (name, entry["comment"][:80]))
        if entry["extra"]:
            findings.append("%s: %d bytes of extra field data" % (name, len(entry["extra"])))
        stored = local_name(data, entry["local_offset"])
        if stored is None:
            findings.append("%s: local header missing at offset %d" % (name, entry["local_offset"]))
        elif stored != name:
            findings.append("%s: local header names it %r (central and local headers disagree)" % (name, stored))
        if ".." in name.replace("\\", "/").split("/") or name.startswith("/"):
            findings.append("%s: path traversal in file name" % name)
    return findings


def _run(args: argparse.Namespace) -> int:
    with open(args.file, "rb") as handle:
        data = handle.read()
    findings = inspect(data)
    if args.json:
        output.dump({"file": args.file, "findings": findings})
        return 0
    for line in findings:
        print(line)
    if not findings:
        print("nothing unusual found")
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("zipinfo", help="find hidden data and oddities in a ZIP archive")
    p.add_argument("file")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
