"""Canonical hex dump, like hexdump -C."""

import argparse

from . import output
from typing import Iterator


def dump(data: bytes, width: int = 16, start: int = 0) -> Iterator[str]:
    """Yield formatted lines for the data."""
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hexes = " ".join("%02x" % b for b in chunk)
        if width == 16 and len(chunk) > 8:
            hexes = hexes[:23] + " " + hexes[23:]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        yield "%08x  %-*s  |%s|" % (start + i, width * 3 + 1, hexes, text)


def _run(args: argparse.Namespace) -> int:
    with open(args.file, "rb") as handle:
        handle.seek(args.skip)
        data = handle.read(args.length) if args.length else handle.read()
    if args.json:
        output.dump({"file": args.file, "offset": args.skip, "length": len(data), "hex": data.hex()})
        return 0
    for line in dump(data, start=args.skip):
        print(line)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("hexdump", help="hex and ASCII dump of a file")
    p.add_argument("file")
    p.add_argument("-s", "--skip", type=int, default=0, help="start at this byte offset")
    p.add_argument("-n", "--length", type=int, default=0, help="bytes to show (0 = all)")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
