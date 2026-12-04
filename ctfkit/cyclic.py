"""De Bruijn cyclic patterns for finding buffer overflow offsets."""

import argparse
import itertools
import string

from . import output
from typing import Iterator

ALPHABET = string.ascii_lowercase


DEFAULT_SEARCH_LIMIT = 200_000


def iter_de_bruijn(alphabet: str, n: int) -> Iterator[str]:
    """Yield the de Bruijn sequence B(k, n) one character at a time.

    It is lazy, so a short prefix of a huge sequence (26**8 characters) is cheap.
    """
    k = len(alphabet)
    a = [0] * k * n

    def db(t: int, p: int) -> Iterator[str]:
        if t > n:
            if n % p == 0:
                for i in range(1, p + 1):
                    yield alphabet[a[i]]
        else:
            a[t] = a[t - p]
            yield from db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                yield from db(t + 1, t)

    return db(1, 1)


def de_bruijn(alphabet: str, n: int) -> str:
    """The whole sequence as a string. Only use this for small alphabets and n."""
    return "".join(iter_de_bruijn(alphabet, n))


def pattern(length: int, n: int = 4, alphabet: str = ALPHABET) -> str:
    """First `length` characters of the cyclic pattern. Every n-gram is unique."""
    if length > len(alphabet) ** n:
        raise ValueError("pattern of %d is longer than the %d available for n=%d"
                         % (length, len(alphabet) ** n, n))
    return "".join(itertools.islice(iter_de_bruijn(alphabet, n), length))


def find_offset(value: str | int, n: int = 4, alphabet: str = ALPHABET,
                max_length: int = DEFAULT_SEARCH_LIMIT) -> int | None:
    """Offset of a crashed address or substring inside the pattern, or None.

    `value` may be text, or an int holding the little-endian bytes of the pattern
    (for example the value of EIP/RIP after a crash). Only the first `max_length`
    characters of the pattern are searched.
    """
    if isinstance(value, int):
        width = max(n, (value.bit_length() + 7) // 8)
        value = value.to_bytes(width, "little").decode("latin-1")
    if len(value) < n:
        raise ValueError("need at least %d characters to locate an offset" % n)
    seq = pattern(min(max_length, len(alphabet) ** n), n, alphabet)
    pos = seq.find(value)
    return pos if pos != -1 else None


def _run(args: argparse.Namespace) -> int:
    if args.find is not None:
        text = args.find
        if text.lower().startswith("0x"):
            offset = find_offset(int(text, 16), args.n)
        else:
            offset = find_offset(text, args.n)
        if offset is None:
            if args.json:
                output.dump({"found": False})
            else:
                print("not found in the pattern")
            return 1
        if args.json:
            output.dump({"found": True, "offset": offset})
        else:
            print("offset %d" % offset)
        return 0
    result = pattern(args.length, args.n)
    if args.json:
        output.dump({"length": args.length, "n": args.n, "pattern": result})
        return 0
    print(result)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("cyclic", help="cyclic pattern generator and offset finder")
    p.add_argument("length", type=int, nargs="?", default=100, help="pattern length to print")
    p.add_argument("-n", type=int, default=4, help="unique sequence length (4 for 32-bit, 8 for 64-bit)")
    p.add_argument("-f", "--find", metavar="VALUE", help="find offset of a substring or 0x-prefixed register value")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
