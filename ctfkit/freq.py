"""Letter frequency analysis and index of coincidence."""

import argparse
import string
import sys
from collections import Counter

from . import output


def letter_counts(text: str) -> Counter:
    """Count a-z letters, case-insensitively."""
    return Counter(c for c in text.lower() if c in string.ascii_lowercase)


def index_of_coincidence(text: str) -> float:
    """About 0.066 for English, about 0.038 for uniformly random letters."""
    counts = letter_counts(text)
    n = sum(counts.values())
    if n < 2:
        return 0.0
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def _run(args: argparse.Namespace) -> int:
    text = args.text if args.text is not None else sys.stdin.read()
    counts = letter_counts(text)
    total = sum(counts.values())
    if not total:
        print("no letters found")
        return 1
    ioc = index_of_coincidence(text)
    kind = "looks like a single-alphabet cipher or plain English" if ioc > 0.055 else "looks polyalphabetic or random"
    if args.json:
        output.dump({
            "counts": dict(counts.most_common()),
            "letters": total,
            "index_of_coincidence": ioc,
            "assessment": kind,
        })
        return 0
    for letter, count in counts.most_common():
        pct = 100.0 * count / total
        print("%s %5d %5.1f%% %s" % (letter, count, pct, "#" * int(pct)))
    print("index of coincidence: %.4f (%s)" % (ioc, kind))
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("freq", help="letter frequencies and index of coincidence")
    p.add_argument("text", nargs="?", help="text to analyse (default: stdin)")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
