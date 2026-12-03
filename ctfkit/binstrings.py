"""Extract printable strings from binary files, like the strings(1) tool."""

import re
import sys


def extract(data, min_length=4, wide=False):
    """Yield (offset, text) for runs of printable ASCII, or UTF-16LE with wide."""
    if wide:
        pattern = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)
    else:
        pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    for match in pattern.finditer(data):
        raw = match.group()
        text = raw.decode("utf-16-le") if wide else raw.decode("ascii")
        yield match.start(), text


def _run(args):
    if args.file == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(args.file, "rb") as handle:
            data = handle.read()
    for offset, text in extract(data, args.min_length, args.wide):
        if args.offsets:
            print("%08x %s" % (offset, text))
        else:
            print(text)
    return 0


def register(sub):
    p = sub.add_parser("strings", help="extract printable strings from a file")
    p.add_argument("file", help="path, or - for stdin")
    p.add_argument("-n", "--min-length", type=int, default=4)
    p.add_argument("-w", "--wide", action="store_true", help="UTF-16LE strings")
    p.add_argument("-o", "--offsets", action="store_true", help="show hex offsets")
    p.set_defaults(func=_run)
