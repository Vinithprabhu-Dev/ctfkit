"""Helpers that build small PNG files for tests."""

import struct
import zlib


def chunk(ctype, payload):
    return (struct.pack(">I", len(payload)) + ctype + payload
            + struct.pack(">I", zlib.crc32(ctype + payload)))


def make_png(width, height, rows, color_type=2, extra_chunks=()):
    """rows is a list of bytes objects, one per scanline, without filter bytes."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    raw = b"".join(b"\x00" + row for row in rows)
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
    for ctype, payload in extra_chunks:
        out += chunk(ctype, payload)
    return out + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
