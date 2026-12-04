"""Classical ciphers: Caesar, Atbash and Vigenere."""

import argparse
import math
import string

from . import output
from .freq import index_of_coincidence
from .scoring import bigram_score, score_text

_LOWER = string.ascii_lowercase
_UPPER = string.ascii_uppercase


def _shift_char(ch: str, shift: int) -> str:
    if ch in _LOWER:
        return _LOWER[(_LOWER.index(ch) + shift) % 26]
    if ch in _UPPER:
        return _UPPER[(_UPPER.index(ch) + shift) % 26]
    return ch


def caesar(text: str, shift: int) -> str:
    """Shift letters by `shift` positions. Other characters pass through."""
    return "".join(_shift_char(ch, shift) for ch in text)


def caesar_bruteforce(text: str) -> list[tuple[int, str, float]]:
    """Try all 25 shifts. Returns [(shift, plaintext, score)] best first."""
    results = []
    for shift in range(1, 26):
        plain = caesar(text, -shift)
        results.append((shift, plain, score_text(plain)))
    results.sort(key=lambda item: item[2], reverse=True)
    return results


def atbash(text: str) -> str:
    """Atbash maps a to z, b to y and so on. It is its own inverse."""
    out = []
    for ch in text:
        if ch in _LOWER:
            out.append(_LOWER[25 - _LOWER.index(ch)])
        elif ch in _UPPER:
            out.append(_UPPER[25 - _UPPER.index(ch)])
        else:
            out.append(ch)
    return "".join(out)


def vigenere(text: str, key: str, decrypt: bool = False) -> str:
    """Vigenere cipher. The key advances only on letters."""
    shifts = [ord(k) - ord("a") for k in key.lower() if k.isalpha()]
    if not shifts:
        raise ValueError("key must contain at least one letter")
    out = []
    i = 0
    for ch in text:
        if ch.isalpha() and ch in _LOWER + _UPPER:
            shift = shifts[i % len(shifts)]
            out.append(_shift_char(ch, -shift if decrypt else shift))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


ENGLISH_IOC_THRESHOLD = 0.06

_ENGLISH_LETTERS = {
    "a": 8.17, "b": 1.49, "c": 2.78, "d": 4.25, "e": 12.70, "f": 2.23, "g": 2.02,
    "h": 6.09, "i": 6.97, "j": 0.15, "k": 0.77, "l": 4.03, "m": 2.41, "n": 6.75,
    "o": 7.51, "p": 1.93, "q": 0.10, "r": 5.99, "s": 6.33, "t": 9.06, "u": 2.76,
    "v": 0.98, "w": 2.36, "x": 0.15, "y": 1.97, "z": 0.07,
}


def _letters_only(text: str) -> str:
    return "".join(c for c in text.lower() if c in _LOWER)


def guess_vigenere_key_length(text: str, max_length: int = 20) -> int:
    """Pick the shortest key length whose columns look like English (IoC near 0.066)."""
    letters = _letters_only(text)
    scored = []
    for length in range(1, max_length + 1):
        columns = [letters[i::length] for i in range(length)]
        usable = [c for c in columns if len(c) > 1]
        if not usable:
            break
        scored.append((length, sum(index_of_coincidence(c) for c in usable) / len(usable)))
    if not scored:
        raise ValueError("ciphertext too short")
    # Multiples of the true length score as well as it does, so take the first
    # one that looks like English. English is about 0.066, random is 0.038.
    for length, ioc in scored:
        if ioc >= ENGLISH_IOC_THRESHOLD:
            return length
    return max(scored, key=lambda item: item[1])[0]


def _best_shift(column: str) -> int:
    """Caesar shift that makes the column's letter distribution closest to English."""
    n = len(column)
    best_shift, best_cost = 0, None
    for shift in range(26):
        cost = 0.0
        for letter, expected in _ENGLISH_LETTERS.items():
            observed = 100.0 * sum(
                1 for c in column if (ord(c) - 97 - shift) % 26 == ord(letter) - 97
            ) / n
            cost += (observed - expected) ** 2 / expected
        if best_cost is None or cost < best_cost:
            best_shift, best_cost = shift, cost
    return best_shift


def crack_vigenere(text: str, max_length: int = 20) -> tuple[str, str]:
    """Recover a Vigenere key from ciphertext alone. Returns (key, plaintext)."""
    letters = _letters_only(text)
    length = guess_vigenere_key_length(text, max_length)
    key = "".join(chr(97 + _best_shift(letters[i::length])) for i in range(length))
    return key, vigenere(text, key, decrypt=True)


def affine(text: str, a: int, b: int, decrypt: bool = False) -> str:
    """Affine cipher: E(x) = a*x + b mod 26. `a` must be coprime with 26."""
    if math.gcd(a, 26) != 1:
        raise ValueError("a must be coprime with 26 (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)")
    inv = pow(a, -1, 26) if decrypt else 0
    out = []
    for ch in text:
        if ch in _LOWER or ch in _UPPER:
            base = ord("a") if ch in _LOWER else ord("A")
            x = ord(ch) - base
            y = (inv * (x - b)) % 26 if decrypt else (a * x + b) % 26
            out.append(chr(base + y))
        else:
            out.append(ch)
    return "".join(out)


def affine_bruteforce(text: str) -> list[tuple[int, int, str, float]]:
    """Try all 312 valid keys. Returns [(a, b, plaintext, score)] best first."""
    results = []
    for a in range(1, 26, 2):
        if math.gcd(a, 26) != 1:
            continue
        for b in range(26):
            plain = affine(text, a, b, decrypt=True)
            results.append((a, b, plain, score_text(plain) + 20 * bigram_score(plain)))
    results.sort(key=lambda item: item[3], reverse=True)
    return results


def _run_caesar(args: argparse.Namespace) -> int:
    text = output.read_text_arg(args)
    if args.brute:
        results = caesar_bruteforce(text)[: args.top]
        if args.json:
            output.dump({"candidates": [
                {"shift": shift, "score": score, "plaintext": plain}
                for shift, plain, score in results
            ]})
            return 0
        for shift, plain, score in results:
            print("%2d  %6.2f  %s" % (shift, score, plain))
        return 0
    print(caesar(text, -args.shift if args.decrypt else args.shift))
    return 0


def _run_affine(args: argparse.Namespace) -> int:
    text = output.read_text_arg(args)
    if args.brute:
        results = affine_bruteforce(text)[: args.top]
        if args.json:
            output.dump({"candidates": [
                {"a": a, "b": b, "score": score, "plaintext": plain}
                for a, b, plain, score in results
            ]})
            return 0
        for a, b, plain, score in results:
            print("a=%-2d b=%-2d  %6.2f  %s" % (a, b, score, plain))
        return 0
    print(affine(text, args.a, args.b, decrypt=args.decrypt))
    return 0


def _run_vigenere_crack(args: argparse.Namespace) -> int:
    key, plain = crack_vigenere(output.read_text_arg(args), args.max_length)
    if args.json:
        output.dump({"key": key, "key_length": len(key), "plaintext": plain})
        return 0
    print("key: %s" % key)
    print(plain)
    return 0


def _run_atbash(args: argparse.Namespace) -> None:
    print(atbash(output.read_text_arg(args)))


def _run_vigenere(args: argparse.Namespace) -> None:
    print(vigenere(output.read_text_arg(args), args.key, decrypt=args.decrypt))


def register(sub: argparse._SubParsersAction) -> None:
    c = sub.add_parser("caesar", help="Caesar cipher, with brute force")
    c.add_argument("text", nargs="?", help="text, or stdin when omitted")
    c.add_argument("-s", "--shift", type=int, default=3)
    c.add_argument("-d", "--decrypt", action="store_true")
    c.add_argument("-b", "--brute", action="store_true", help="try every shift, best guess first")
    c.add_argument("--top", type=int, default=5, help="results to show with --brute")
    output.add_json_flag(c)
    c.set_defaults(func=_run_caesar)
    a = sub.add_parser("atbash", help="Atbash cipher")
    a.add_argument("text", nargs="?", help="text, or stdin when omitted")
    a.set_defaults(func=_run_atbash)
    v = sub.add_parser("vigenere", help="Vigenere cipher")
    v.add_argument("key")
    v.add_argument("text", nargs="?", help="text, or stdin when omitted")
    v.add_argument("-d", "--decrypt", action="store_true")
    v.set_defaults(func=_run_vigenere)
    f = sub.add_parser("affine", help="affine cipher, with brute force")
    f.add_argument("text", nargs="?", help="text, or stdin when omitted")
    f.add_argument("-a", type=int, default=5)
    f.add_argument("-b", type=int, default=8)
    f.add_argument("-d", "--decrypt", action="store_true")
    f.add_argument("--brute", action="store_true")
    f.add_argument("--top", type=int, default=3)
    output.add_json_flag(f)
    f.set_defaults(func=_run_affine)
    k = sub.add_parser("vigenere-crack", help="recover a Vigenere key from ciphertext")
    k.add_argument("text", nargs="?", help="text, or stdin when omitted")
    k.add_argument("--max-length", type=int, default=20)
    output.add_json_flag(k)
    k.set_defaults(func=_run_vigenere_crack)
