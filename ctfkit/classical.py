"""Classical ciphers: Caesar, Atbash and Vigenere."""

import math
import string

from .scoring import bigram_score, score_text

_LOWER = string.ascii_lowercase
_UPPER = string.ascii_uppercase


def _shift_char(ch, shift):
    if ch in _LOWER:
        return _LOWER[(_LOWER.index(ch) + shift) % 26]
    if ch in _UPPER:
        return _UPPER[(_UPPER.index(ch) + shift) % 26]
    return ch


def caesar(text, shift):
    """Shift letters by `shift` positions. Other characters pass through."""
    return "".join(_shift_char(ch, shift) for ch in text)


def caesar_bruteforce(text):
    """Try all 25 shifts. Returns [(shift, plaintext, score)] best first."""
    results = []
    for shift in range(1, 26):
        plain = caesar(text, -shift)
        results.append((shift, plain, score_text(plain)))
    results.sort(key=lambda item: item[2], reverse=True)
    return results


def atbash(text):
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


def vigenere(text, key, decrypt=False):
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


def affine(text, a, b, decrypt=False):
    """Affine cipher: E(x) = a*x + b mod 26. `a` must be coprime with 26."""
    if math.gcd(a, 26) != 1:
        raise ValueError("a must be coprime with 26 (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)")
    inv = pow(a, -1, 26) if decrypt else None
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


def affine_bruteforce(text):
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


def _run_caesar(args):
    if args.brute:
        for shift, plain, score in caesar_bruteforce(args.text)[: args.top]:
            print("%2d  %6.2f  %s" % (shift, score, plain))
        return 0
    print(caesar(args.text, -args.shift if args.decrypt else args.shift))


def _run_affine(args):
    if args.brute:
        for a, b, plain, score in affine_bruteforce(args.text)[: args.top]:
            print("a=%-2d b=%-2d  %6.2f  %s" % (a, b, score, plain))
        return 0
    print(affine(args.text, args.a, args.b, decrypt=args.decrypt))


def _run_atbash(args):
    print(atbash(args.text))


def _run_vigenere(args):
    print(vigenere(args.text, args.key, decrypt=args.decrypt))


def register(sub):
    c = sub.add_parser("caesar", help="Caesar cipher, with brute force")
    c.add_argument("text")
    c.add_argument("-s", "--shift", type=int, default=3)
    c.add_argument("-d", "--decrypt", action="store_true")
    c.add_argument("-b", "--brute", action="store_true", help="try every shift, best guess first")
    c.add_argument("--top", type=int, default=5, help="results to show with --brute")
    c.set_defaults(func=_run_caesar)
    a = sub.add_parser("atbash", help="Atbash cipher")
    a.add_argument("text")
    a.set_defaults(func=_run_atbash)
    v = sub.add_parser("vigenere", help="Vigenere cipher")
    v.add_argument("key")
    v.add_argument("text")
    v.add_argument("-d", "--decrypt", action="store_true")
    v.set_defaults(func=_run_vigenere)
    f = sub.add_parser("affine", help="affine cipher, with brute force")
    f.add_argument("text")
    f.add_argument("-a", type=int, default=5)
    f.add_argument("-b", type=int, default=8)
    f.add_argument("-d", "--decrypt", action="store_true")
    f.add_argument("--brute", action="store_true")
    f.add_argument("--top", type=int, default=3)
    f.set_defaults(func=_run_affine)
