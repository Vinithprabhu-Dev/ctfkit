"""Shannon entropy, for spotting packed, compressed or encrypted data."""

import argparse
import math
import sys
from collections import Counter

from . import output

BLOCK_SIZE = 256
HIGH_ENTROPY = 7.2


def shannon(data: bytes) -> float:
    """Entropy in bits per byte, from 0.0 to 8.0."""
    if not data:
        return 0.0
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in Counter(data).values())


def block_entropy(data: bytes, size: int = BLOCK_SIZE) -> list[tuple[int, float]]:
    """Entropy of each consecutive block. Returns [(offset, entropy)]."""
    return [(i, shannon(data[i:i + size])) for i in range(0, len(data), size)]


def verdict(value: float) -> str:
    if value >= HIGH_ENTROPY:
        return "high (compressed, encrypted or random)"
    if value >= 5.0:
        return "medium (text, code or mixed data)"
    return "low (repetitive or sparse)"


def _run(args: argparse.Namespace) -> int:
    if args.file:
        with open(args.file, "rb") as handle:
            data = handle.read()
    elif args.text is not None:
        data = args.text.encode("utf-8")
    else:
        data = sys.stdin.buffer.read()
    value = shannon(data)
    if args.json:
        result: dict[str, object] = {"bytes": len(data), "entropy": value, "verdict": verdict(value)}
        if args.blocks:
            result["blocks"] = [{"offset": o, "entropy": e} for o, e in block_entropy(data, args.block_size)]
        output.dump(result)
        return 0
    print("%.4f bits/byte  %s" % (value, verdict(value)))
    if args.blocks:
        for offset, ent in block_entropy(data, args.block_size):
            print("0x%08x  %.3f  %s" % (offset, ent, "#" * int(ent * 4)))
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("entropy", help="Shannon entropy of text, a file or stdin")
    p.add_argument("text", nargs="?")
    p.add_argument("-f", "--file")
    p.add_argument("--blocks", action="store_true", help="show entropy per block")
    p.add_argument("--block-size", type=int, default=BLOCK_SIZE)
    output.add_json_flag(p)
    p.set_defaults(func=_run)
