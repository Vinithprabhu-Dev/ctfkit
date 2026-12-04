"""Extract printable strings from binary files, like the strings(1) tool."""

import argparse
import re
import sys
from typing import Iterator

from . import output


def extract(data: bytes, min_length: int = 4, wide: bool = False) -> Iterator[tuple[int, str]]:
    """Yield (offset, text) for runs of printable ASCII, or UTF-16LE with wide."""
    if wide:
        pattern = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)
    else:
        pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    for match in pattern.finditer(data):
        raw = match.group()
        text = raw.decode("utf-16-le") if wide else raw.decode("ascii")
        yield match.start(), text


def _run(args: argparse.Namespace) -> int:
    if args.file == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(args.file, "rb") as handle:
            data = handle.read()
    found = list(extract(data, args.min_length, args.wide))
    if args.json:
        output.dump({
            "file": args.file,
            "strings": [{"offset": offset, "text": text} for offset, text in found],
        })
        return 0
    for offset, text in found:
        if args.offsets:
            print("%08x %s" % (offset, text))
        else:
            print(text)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("strings", help="extract printable strings from a file")
    p.add_argument("file", help="path, or - for stdin")
    p.add_argument("-n", "--min-length", type=int, default=4)
    p.add_argument("-w", "--wide", action="store_true", help="UTF-16LE strings")
    p.add_argument("-o", "--offsets", action="store_true", help="show hex offsets")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
