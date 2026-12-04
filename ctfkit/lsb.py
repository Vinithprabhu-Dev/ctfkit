"""Least-significant-bit steganography: extract hidden data from PNG and BMP images."""

import argparse
import sys
from typing import Iterator

from . import output
from . import pixels

CHANNEL_INDEX = {"r": 0, "g": 1, "b": 2, "a": 3}


def _bit_stream(image: pixels.Image, channels: str, bits: int, by_column: bool) -> Iterator[int]:
    wanted = []
    for name in channels:
        idx = CHANNEL_INDEX[name]
        if idx >= image.channels:
            raise ValueError("image has no %s channel" % name.upper())
        wanted.append(idx)
    coords = (
        ((x, y) for x in range(image.width) for y in range(image.height))
        if by_column
        else ((x, y) for y in range(image.height) for x in range(image.width))
    )
    for x, y in coords:
        row = image.rows[y]
        for idx in wanted:
            value = row[x * image.channels + idx]
            for bit in range(bits - 1, -1, -1):
                yield (value >> bit) & 1


def extract(image: pixels.Image, channels: str = "rgb", bits: int = 1,
            by_column: bool = False, lsb_first: bool = False) -> bytes:
    """Collect hidden bits into bytes.

    channels: letters from "rgba" in the order they are read per pixel.
    bits: how many low bits of each channel carry data.
    lsb_first: pack each output byte starting from its least significant bit.
    """
    if not channels or set(channels) - set(CHANNEL_INDEX):
        raise ValueError("channels must be letters from r, g, b, a")
    if not 1 <= bits <= 8:
        raise ValueError("bits must be between 1 and 8")
    out = bytearray()
    acc = count = 0
    for bit in _bit_stream(image, channels, bits, by_column):
        if lsb_first:
            acc |= bit << count
        else:
            acc = (acc << 1) | bit
        count += 1
        if count == 8:
            out.append(acc)
            acc = count = 0
    return bytes(out)


def embed(image: pixels.Image, message: bytes, channels: str = "rgb") -> pixels.Image:
    """Hide message bytes in the lowest bit of each channel, row by row, MSB first.

    Matches what extract() reads with its defaults. Returns a new Image.
    """
    if not channels or set(channels) - set(CHANNEL_INDEX):
        raise ValueError("channels must be letters from r, g, b, a")
    wanted = [CHANNEL_INDEX[c] for c in channels]
    if max(wanted) >= image.channels:
        raise ValueError("image does not have all the requested channels")
    capacity = image.width * image.height * len(wanted) // 8
    if len(message) > capacity:
        raise ValueError("message is %d bytes but the image only holds %d" % (len(message), capacity))
    bits = [(byte >> i) & 1 for byte in message for i in range(7, -1, -1)]
    rows = [bytearray(r) for r in image.rows]
    k = 0
    for y in range(image.height):
        for x in range(image.width):
            for idx in wanted:
                if k >= len(bits):
                    return pixels.Image(image.width, image.height, image.channels, rows)
                pos = x * image.channels + idx
                rows[y][pos] = (rows[y][pos] & 0xFE) | bits[k]
                k += 1
    return pixels.Image(image.width, image.height, image.channels, rows)


def printable_prefix(data: bytes, minimum: int = 4) -> str:
    """Return the leading run of printable ASCII if it is at least `minimum` long."""
    end = 0
    while end < len(data) and (32 <= data[end] < 127 or data[end] in (9, 10, 13)):
        end += 1
    return data[:end].decode("ascii") if end >= minimum else ""


def _run(args: argparse.Namespace) -> int:
    with open(args.file, "rb") as handle:
        image = pixels.load(handle.read())
    if args.scan:
        hits = []
        for channels in ("rgb", "r", "g", "b", "bgr", "rgba"):
            if image.channels < 4 and "a" in channels:
                continue
            for lsb_first in (False, True):
                for by_column in (False, True):
                    data = extract(image, channels, 1, by_column, lsb_first)
                    text = printable_prefix(data)
                    if text:
                        hits.append({
                            "channels": channels,
                            "bit_order": "lsb-first" if lsb_first else "msb-first",
                            "layout": "column-major" if by_column else "row-major",
                            "preview": text[:80],
                        })
        if args.json:
            output.dump({"found": bool(hits), "results": hits})
        elif hits:
            for hit in hits:
                print("channels=%(channels)s %(bit_order)s %(layout)s: %(preview)s" % hit)
        else:
            print("no printable text found in the common LSB layouts")
        return 0 if hits else 1
    data = extract(image, args.channels, args.bits, args.column_major, args.lsb_first)
    if args.length:
        data = data[: args.length]
    if args.json:
        output.dump({
            "file": args.file,
            "channels": args.channels,
            "bits": args.bits,
            "column_major": args.column_major,
            "lsb_first": args.lsb_first,
            "length": len(data),
            "hex": data.hex(),
        })
        return 0
    sys.stdout.buffer.write(data)
    return 0


def _run_hide(args: argparse.Namespace) -> None:
    with open(args.file, "rb") as handle:
        image = pixels.load(handle.read())
    hidden = embed(image, args.message.encode("utf-8"), args.channels)
    with open(args.output, "wb") as out:
        out.write(pixels.encode_png(hidden))
    if args.json:
        output.dump({"output": args.output, "message_bytes": len(args.message.encode("utf-8"))})
        return
    print("wrote %s" % args.output)


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("lsb", help="extract LSB-hidden data from PNG or BMP images")
    p.add_argument("file")
    p.add_argument("-c", "--channels", default="rgb", help="channel order, e.g. rgb, bgr, r, rgba")
    p.add_argument("-b", "--bits", type=int, default=1, help="low bits per channel")
    p.add_argument("--column-major", action="store_true", help="walk pixels down columns")
    p.add_argument("--lsb-first", action="store_true", help="pack bytes from the low bit up")
    p.add_argument("-n", "--length", type=int, default=0, help="only output the first N bytes")
    p.add_argument("--scan", action="store_true", help="try common layouts and show printable results")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
    h = sub.add_parser("lsbhide", help="hide a message in the LSBs of a PNG or BMP, write a PNG")
    h.add_argument("file")
    h.add_argument("message")
    h.add_argument("-o", "--output", required=True)
    h.add_argument("-c", "--channels", default="rgb")
    output.add_json_flag(h)
    h.set_defaults(func=_run_hide)
