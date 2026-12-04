"""List the chunks of a PNG file and show its text metadata."""

import argparse
import struct
import zlib
from typing import Iterator

from . import output

SIGNATURE = b"\x89PNG\r\n\x1a\n"


def iter_chunks(data: bytes) -> Iterator[tuple[int, str, bytes, bool]]:
    """Yield (offset, type, payload, crc_ok) for each chunk."""
    if data[:8] != SIGNATURE:
        raise ValueError("not a PNG file (bad signature)")
    pos = 8
    while pos < len(data):
        if pos + 12 > len(data):
            raise ValueError("truncated chunk header at offset %d" % pos)
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        end = pos + 8 + length
        if end + 4 > len(data):
            raise ValueError("chunk at offset %d runs past the end of the file" % pos)
        payload = data[pos + 8:end]
        (crc,) = struct.unpack(">I", data[end:end + 4])
        yield pos, ctype.decode("latin-1"), payload, crc == zlib.crc32(ctype + payload)
        pos = end + 4
        if ctype == b"IEND":
            break


def parse_ihdr(payload: bytes) -> dict[str, int]:
    width, height, depth, color, comp, filt, interlace = struct.unpack(">IIBBBBB", payload)
    return {"width": width, "height": height, "bit_depth": depth,
            "color_type": color, "interlace": interlace}


def text_of(ctype: str, payload: bytes) -> tuple[str, str] | None:
    """Return (keyword, text) for tEXt, zTXt and iTXt chunks, else None."""
    if ctype == "tEXt":
        key, _, value = payload.partition(b"\x00")
        return key.decode("latin-1"), value.decode("latin-1")
    if ctype == "zTXt":
        key, _, rest = payload.partition(b"\x00")
        return key.decode("latin-1"), zlib.decompress(rest[1:]).decode("latin-1")
    if ctype == "iTXt":
        key, _, rest = payload.partition(b"\x00")
        flag, method = rest[0], rest[1]
        rest = rest[2:]
        _lang, _, rest = rest.partition(b"\x00")
        _trans, _, body = rest.partition(b"\x00")
        if flag:
            body = zlib.decompress(body)
        return key.decode("utf-8", "replace"), body.decode("utf-8", "replace")
    return None


def _run(args: argparse.Namespace) -> int:
    with open(args.file, "rb") as handle:
        data = handle.read()
    seen_iend = False
    chunks = []
    for offset, ctype, payload, crc_ok in iter_chunks(data):
        chunk = {"offset": offset, "type": ctype, "length": len(payload), "crc_ok": crc_ok}
        if not args.json:
            note = "" if crc_ok else "  BAD CRC"
            print("0x%08x  %-4s  %8d bytes%s" % (offset, ctype, len(payload), note))
        if ctype == "IHDR":
            info = parse_ihdr(payload)
            chunk["ihdr"] = info
            if not args.json:
                print("            %dx%d, depth %d, color type %d, interlace %d" % (
                    info["width"], info["height"], info["bit_depth"], info["color_type"], info["interlace"]))
        text = text_of(ctype, payload)
        if text:
            chunk["text"] = {"key": text[0], "value": text[1]}
            if not args.json:
                print("            %s = %s" % text)
        chunks.append(chunk)
        seen_iend = seen_iend or ctype == "IEND"
    if args.json:
        output.dump({"file": args.file, "truncated": not seen_iend, "chunks": chunks})
    elif not seen_iend:
        print("warning: no IEND chunk, file is truncated or damaged")
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("pngchunks", help="list PNG chunks, text metadata and bad CRCs")
    p.add_argument("file")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
