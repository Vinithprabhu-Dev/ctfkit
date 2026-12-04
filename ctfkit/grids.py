"""Grid ciphers: Playfair and the Polybius square."""

import argparse

from . import output

ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # 25 letters, J is folded into I


def _clean(text: str) -> str:
    return "".join("I" if c == "J" else c for c in text.upper() if c.isalpha())


def make_square(key: str) -> str:
    """Build a 5x5 square from a keyword. Returns a 25-character string."""
    seen = []
    for ch in _clean(key) + ALPHABET:
        if ch not in seen:
            seen.append(ch)
    return "".join(seen)


def _pairs(text: str, pad: str = "X") -> list[tuple[str, str]]:
    """Split into digraphs, separating double letters with a pad and padding the end."""
    letters = list(_clean(text))
    pairs = []
    i = 0
    while i < len(letters):
        a = letters[i]
        b = letters[i + 1] if i + 1 < len(letters) else None
        if b is None:
            pairs.append((a, pad if a != pad else "Q"))
            i += 1
        elif a == b:
            pairs.append((a, pad if a != pad else "Q"))
            i += 1
        else:
            pairs.append((a, b))
            i += 2
    return pairs


def _shift_pair(square: str, a: str, b: str, step: int) -> tuple[str, str]:
    ra, ca = divmod(square.index(a), 5)
    rb, cb = divmod(square.index(b), 5)
    if ra == rb:
        return square[ra * 5 + (ca + step) % 5], square[rb * 5 + (cb + step) % 5]
    if ca == cb:
        return square[((ra + step) % 5) * 5 + ca], square[((rb + step) % 5) * 5 + cb]
    return square[ra * 5 + cb], square[rb * 5 + ca]


def playfair_encrypt(text: str, key: str) -> str:
    square = make_square(key)
    return "".join(x + y for x, y in (_shift_pair(square, a, b, 1) for a, b in _pairs(text)))


def playfair_decrypt(text: str, key: str) -> str:
    """Decrypt. Padding letters are left in place, since they cannot be told apart from real text."""
    square = make_square(key)
    letters = _clean(text)
    if len(letters) % 2:
        raise ValueError("Playfair ciphertext must have an even number of letters")
    out: list[str] = []
    for i in range(0, len(letters), 2):
        a, b = letters[i], letters[i + 1]
        if a == b:
            raise ValueError("ciphertext has a double letter pair %s%s, not valid Playfair" % (a, b))
        out.extend(_shift_pair(square, a, b, -1))
    return "".join(out)


def polybius_encrypt(text: str, key: str = "") -> str:
    """Each letter becomes its row and column digits (1-5), e.g. H -> 23."""
    square = make_square(key)
    return " ".join("%d%d" % (square.index(c) // 5 + 1, square.index(c) % 5 + 1) for c in _clean(text))


def polybius_decrypt(text: str, key: str = "") -> str:
    square = make_square(key)
    digits = [c for c in text if c.isdigit()]
    if len(digits) % 2:
        raise ValueError("Polybius input needs an even number of digits")
    out = []
    for i in range(0, len(digits), 2):
        row, col = int(digits[i]), int(digits[i + 1])
        if not (1 <= row <= 5 and 1 <= col <= 5):
            raise ValueError("Polybius digits must be 1 to 5, got %d%d" % (row, col))
        out.append(square[(row - 1) * 5 + col - 1])
    return "".join(out)


def _run(args: argparse.Namespace) -> None:
    funcs = {
        ("playfair", False): playfair_encrypt, ("playfair", True): playfair_decrypt,
        ("polybius", False): polybius_encrypt, ("polybius", True): polybius_decrypt,
    }
    result = funcs[(args.cipher, args.decrypt)](args.text, args.key)
    if args.json:
        output.dump({"cipher": args.cipher, "mode": "decrypt" if args.decrypt else "encrypt", "result": result})
        return
    print(result)


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("grid", help="Playfair and Polybius square ciphers")
    p.add_argument("cipher", choices=["playfair", "polybius"])
    p.add_argument("text")
    p.add_argument("-k", "--key", default="", help="keyword for the square (required for playfair)")
    p.add_argument("-d", "--decrypt", action="store_true")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
