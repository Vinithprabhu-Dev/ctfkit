"""Convert between numbers and text in the bases CTF challenges use."""

import argparse

from . import output

BASES = {"bin": 2, "oct": 8, "dec": 10, "hex": 16}


def parse_number(text: str, base: str) -> int:
    """Parse a number in `base`, accepting 0x/0b/0o prefixes and spaces or underscores."""
    cleaned = text.strip().replace(" ", "").replace("_", "").lower()
    for prefix in ("0x", "0b", "0o"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[2:]
    if not cleaned:
        raise ValueError("empty number")
    try:
        return int(cleaned, BASES[base])
    except ValueError:
        raise ValueError("%r is not a valid %s number" % (text, base))


def format_number(value: int, base: str) -> str:
    if base == "bin":
        return bin(value)
    if base == "oct":
        return oct(value)
    if base == "hex":
        return hex(value)
    return str(value)


def number_to_text(value: int) -> str:
    """Interpret an integer as big-endian bytes and decode it as text."""
    if value < 0:
        raise ValueError("cannot turn a negative number into text")
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return raw.decode("utf-8", errors="replace")


def text_to_number(text: str) -> int:
    return int.from_bytes(text.encode("utf-8"), "big")


def all_forms(value: int) -> dict[str, str]:
    forms = {base: format_number(value, base) for base in BASES}
    if value > 0:
        forms["text"] = number_to_text(value)
    return forms


def _run(args: argparse.Namespace) -> int:
    if args.text:
        value = text_to_number(args.value)
    else:
        value = parse_number(args.value, args.base)
    if args.json:
        output.dump(all_forms(value))
        return 0
    for name, form in all_forms(value).items():
        print("%-4s %s" % (name, form))
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("convert", help="convert a number between bin, oct, dec, hex and text")
    p.add_argument("value")
    p.add_argument("-b", "--base", choices=sorted(BASES), default="dec", help="base of the input")
    p.add_argument("-t", "--text", action="store_true", help="treat the input as text")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
