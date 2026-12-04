"""Estimate password strength without sending the password anywhere."""

import argparse
import getpass
import math
import string

from . import output

COMMON = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123", "letmein",
    "admin", "welcome", "iloveyou", "monkey", "dragon", "football", "baseball",
    "master", "login", "princess", "sunshine", "passw0rd", "p@ssw0rd", "trustno1",
}
_WALKS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")


def charset_size(password: str) -> int:
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += len(string.punctuation)
    if any(ord(c) > 127 or c == " " for c in password):
        size += 32
    return size


def entropy_bits(password: str) -> float:
    """Naive upper bound: length * log2(character pool size)."""
    pool = charset_size(password)
    return len(password) * math.log2(pool) if pool else 0.0


def problems(password: str) -> list[str]:
    found = []
    lowered = password.lower()
    if lowered in COMMON:
        found.append("is one of the most common passwords")
    if len(password) < 12:
        found.append("is shorter than 12 characters")
    if len(set(password)) <= max(1, len(password) // 3):
        found.append("repeats the same few characters")
    for walk in _WALKS:
        for i in range(len(walk) - 3):
            chunk = walk[i:i + 4]
            if chunk in lowered or chunk[::-1] in lowered:
                found.append("contains the keyboard run '%s'" % chunk)
                break
    return found


def rating(password: str) -> str:
    bits = entropy_bits(password)
    if problems_blocking(password):
        bits = min(bits, 28.0)
    if bits < 36:
        return "very weak"
    if bits < 60:
        return "weak"
    if bits < 80:
        return "fair"
    if bits < 100:
        return "strong"
    return "very strong"


def problems_blocking(password: str) -> bool:
    return password.lower() in COMMON


def _run(args: argparse.Namespace) -> int:
    password = args.password if args.password is not None else getpass.getpass("password: ")
    if args.json:
        output.dump({"length": len(password), "entropy_bits": entropy_bits(password),
                     "rating": rating(password), "notes": problems(password)})
        return 0
    print("length:  %d" % len(password))
    print("entropy: %.1f bits (upper bound)" % entropy_bits(password))
    print("rating:  %s" % rating(password))
    for issue in problems(password):
        print("note:    %s" % issue)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("passcheck", help="rate a password locally (prompts if none given)")
    p.add_argument("password", nargs="?", help="avoid this form: it lands in shell history")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
