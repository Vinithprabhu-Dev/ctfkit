"""Transposition ciphers: rail fence and columnar."""

import argparse

from . import output
from .scoring import bigram_score, score_text


def _rail_pattern(length: int, rails: int) -> list[int]:
    """Rail index for each position along the zigzag."""
    if rails < 2:
        raise ValueError("rails must be at least 2")
    cycle = 2 * (rails - 1)
    return [min(i % cycle, cycle - i % cycle) for i in range(length)]


def railfence_encrypt(text: str, rails: int) -> str:
    pattern = _rail_pattern(len(text), rails)
    order = sorted(range(len(text)), key=lambda i: (pattern[i], i))
    return "".join(text[i] for i in order)


def railfence_decrypt(text: str, rails: int) -> str:
    pattern = _rail_pattern(len(text), rails)
    order = sorted(range(len(text)), key=lambda i: (pattern[i], i))
    out = [""] * len(text)
    for char, position in zip(text, order):
        out[position] = char
    return "".join(out)


def railfence_bruteforce(text: str, max_rails: int = 12) -> list[tuple[int, str, float]]:
    """Try 2..max_rails. Returns [(rails, plaintext, score)] best first."""
    results = []
    for rails in range(2, min(max_rails, max(2, len(text) - 1)) + 1):
        plain = railfence_decrypt(text, rails)
        results.append((rails, plain, score_text(plain) + 20 * bigram_score(plain)))
    results.sort(key=lambda item: item[2], reverse=True)
    return results


def _column_order(key: str) -> list[int]:
    if not key:
        raise ValueError("key must not be empty")
    return sorted(range(len(key)), key=lambda i: (key[i], i))


def columnar_encrypt(text: str, key: str, pad: str = "x") -> str:
    """Write text in rows under the key, read columns in alphabetical key order."""
    order = _column_order(key)
    width = len(key)
    text += pad * (-len(text) % width)
    return "".join(text[col::width] for col in order)


def columnar_decrypt(text: str, key: str) -> str:
    order = _column_order(key)
    width = len(key)
    if len(text) % width:
        raise ValueError("ciphertext length must be a multiple of the key length")
    rows = len(text) // width
    columns = {}
    for n, col in enumerate(order):
        columns[col] = text[n * rows:(n + 1) * rows]
    return "".join(columns[c][r] for r in range(rows) for c in range(width))


def _run_rail(args: argparse.Namespace) -> int:
    text = output.read_text_arg(args)
    if args.brute:
        results = railfence_bruteforce(text)[: args.top]
        if args.json:
            output.dump({"candidates": [
                {"rails": rails, "score": score, "plaintext": plain}
                for rails, plain, score in results
            ]})
            return 0
        for rails, plain, score in results:
            print("%2d  %6.2f  %s" % (rails, score, plain))
        return 0
    func = railfence_decrypt if args.decrypt else railfence_encrypt
    print(func(text, args.rails))
    return 0


def _run_columnar(args: argparse.Namespace) -> None:
    func = columnar_decrypt if args.decrypt else columnar_encrypt
    print(func(output.read_text_arg(args), args.key))


def register(sub: argparse._SubParsersAction) -> None:
    r = sub.add_parser("railfence", help="rail fence cipher, with brute force")
    r.add_argument("text", nargs="?", help="text, or stdin when omitted")
    r.add_argument("-r", "--rails", type=int, default=3)
    r.add_argument("-d", "--decrypt", action="store_true")
    r.add_argument("-b", "--brute", action="store_true")
    r.add_argument("--top", type=int, default=3)
    output.add_json_flag(r)
    r.set_defaults(func=_run_rail)
    c = sub.add_parser("columnar", help="columnar transposition cipher")
    c.add_argument("key")
    c.add_argument("text", nargs="?", help="text, or stdin when omitted")
    c.add_argument("-d", "--decrypt", action="store_true")
    c.set_defaults(func=_run_columnar)
