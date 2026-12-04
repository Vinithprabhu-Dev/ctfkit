"""Bacon cipher, using the 26-letter variant (I and J, U and V get their own codes)."""

import argparse
import string

from . import output


def _code(index: int) -> str:
    return format(index, "05b").replace("0", "a").replace("1", "b")


_ENCODE = {ch: _code(i) for i, ch in enumerate(string.ascii_lowercase)}
_DECODE = {code: ch for ch, code in _ENCODE.items()}


def encode(text: str) -> str:
    """Letters become groups of five a/b symbols. Other characters are dropped."""
    return " ".join(_ENCODE[ch] for ch in text.lower() if ch in _ENCODE)


def decode(text: str) -> str:
    """Accepts a/b, A/B, 0/1 in any grouping. Case is ignored."""
    symbols = []
    for ch in text.lower():
        if ch in "a0":
            symbols.append("a")
        elif ch in "b1":
            symbols.append("b")
    stream = "".join(symbols)
    if not stream or len(stream) % 5:
        raise ValueError("Bacon input must contain a multiple of 5 a/b symbols")
    out = []
    for i in range(0, len(stream), 5):
        group = stream[i:i + 5]
        if group not in _DECODE:
            raise ValueError("invalid Bacon group: %s" % group)
        out.append(_DECODE[group])
    return "".join(out)


def _run(args: argparse.Namespace) -> None:
    text = output.read_text_arg(args)
    result = decode(text) if args.decode else encode(text)
    if args.json:
        output.dump({"mode": "decode" if args.decode else "encode", "result": result})
        return
    print(result)


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("bacon", help="Bacon cipher encode and decode")
    p.add_argument("text", nargs="?", help="text, or stdin when omitted")
    p.add_argument("-d", "--decode", action="store_true")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
