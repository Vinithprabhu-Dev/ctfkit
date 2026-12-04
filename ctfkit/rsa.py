"""Textbook RSA helpers and the classic CTF attacks on weak keys."""

import argparse
import math
from typing import Iterator

from . import output


def modinv(a: int, m: int) -> int:
    """Modular inverse of a mod m. Raises ValueError if it does not exist."""
    try:
        return pow(a, -1, m)
    except ValueError:
        raise ValueError("%d has no inverse modulo %d" % (a, m))


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Return (g, x, y) with a*x + b*y == g == gcd(a, b)."""
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def int_to_bytes(n: int) -> bytes:
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def bytes_to_int(data: bytes) -> int:
    return int.from_bytes(data, "big")


def iroot(n: int, k: int) -> int:
    """Integer k-th root: the largest r with r**k <= n."""
    if n < 0 or k < 1:
        raise ValueError("need n >= 0 and k >= 1")
    if n < 2:
        return n
    low, high = 0, 1 << (n.bit_length() // k + 1)
    while low < high:
        mid = (low + high + 1) // 2
        if mid ** k <= n:
            low = mid
        else:
            high = mid - 1
    return low


def decrypt(c: int, p: int, q: int, e: int) -> int:
    """Decrypt c given the prime factors of n and the public exponent."""
    d = modinv(e, (p - 1) * (q - 1))
    return pow(c, d, p * q)


def fermat_factor(n: int, max_steps: int = 1_000_000) -> tuple[int, int] | None:
    """Factor n when its primes are close together. Returns (p, q) or None."""
    if n % 2 == 0:
        return 2, n // 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def small_exponent_root(c: int, e: int) -> int | None:
    """If m**e < n the ciphertext is just m**e, so take the integer root."""
    m = iroot(c, e)
    return m if m ** e == c else None


def common_modulus(n: int, e1: int, e2: int, c1: int, c2: int) -> int:
    """Recover m from two ciphertexts of the same message under one modulus."""
    g, a, b = egcd(e1, e2)
    if g != 1:
        raise ValueError("exponents must be coprime")
    if a < 0:
        c1, a = modinv(c1, n), -a
    if b < 0:
        c2, b = modinv(c2, n), -b
    return (pow(c1, a, n) * pow(c2, b, n)) % n


def _convergents(e: int, n: int) -> Iterator[tuple[int, int]]:
    """Yield (k, d) candidates from the continued fraction of e/n."""
    a, b = e, n
    h0, h1, k0, k1 = 0, 1, 1, 0
    while b:
        q = a // b
        a, b = b, a - q * b
        h0, h1 = h1, q * h1 + h0
        k0, k1 = k1, q * k1 + k0
        yield h1, k1


def wiener(e: int, n: int) -> tuple[int, int, int] | None:
    """Wiener's attack on a small private exponent. Returns (p, q, d) or None."""
    for k, d in _convergents(e, n):
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1  # p + q
        disc = s * s - 4 * n
        if disc < 0:
            continue
        root = math.isqrt(disc)
        if root * root == disc and (s + root) % 2 == 0:
            p, q = (s - root) // 2, (s + root) // 2
            if p * q == n and p > 1:
                return p, q, d
    return None


def _run_factor(args: argparse.Namespace) -> int:
    result = fermat_factor(args.n, args.steps)
    if not result:
        if args.json:
            output.dump({"found": False})
        else:
            print("Fermat factoring failed within %d steps (primes are not close together)" % args.steps)
        return 1
    if args.json:
        output.dump({"found": True, "p": result[0], "q": result[1]})
    else:
        print("p = %d\nq = %d" % result)
    return 0


def _run_decrypt(args: argparse.Namespace) -> None:
    m = decrypt(args.c, args.p, args.q, args.e)
    text = int_to_bytes(m).decode("utf-8", errors="replace")
    if args.json:
        output.dump({"m": m, "text": text})
        return
    print(m)
    print(text)


def _run_wiener(args: argparse.Namespace) -> int:
    result = wiener(args.e, args.n)
    if not result:
        if args.json:
            output.dump({"found": False})
        else:
            print("Wiener's attack did not find a small private exponent")
        return 1
    if args.json:
        output.dump({"found": True, "p": result[0], "q": result[1], "d": result[2]})
    else:
        print("p = %d\nq = %d\nd = %d" % result)
    return 0


def _run_smalle(args: argparse.Namespace) -> int:
    m = small_exponent_root(args.c, args.e)
    if m is None:
        if args.json:
            output.dump({"found": False})
        else:
            print("ciphertext is not a perfect e-th power, so the message wrapped around n")
        return 1
    text = int_to_bytes(m).decode("utf-8", errors="replace")
    if args.json:
        output.dump({"found": True, "m": m, "text": text})
    else:
        print(m)
        print(text)
    return 0


def _run_common(args: argparse.Namespace) -> None:
    m = common_modulus(args.n, args.e1, args.e2, args.c1, args.c2)
    text = int_to_bytes(m).decode("utf-8", errors="replace")
    if args.json:
        output.dump({"m": m, "text": text})
        return
    print(m)
    print(text)


def register(sub: argparse._SubParsersAction) -> None:
    root = sub.add_parser("rsa", help="RSA attacks: factor, decrypt, wiener, smalle, common")
    commands = root.add_subparsers(dest="rsa_command", required=True, metavar="<attack>")
    f = commands.add_parser("factor", help="Fermat factoring for close primes")
    f.add_argument("n", type=int)
    f.add_argument("--steps", type=int, default=1_000_000)
    output.add_json_flag(f)
    f.set_defaults(func=_run_factor)
    d = commands.add_parser("decrypt", help="decrypt with known p and q")
    for name in ("c", "p", "q", "e"):
        d.add_argument("-" + name, type=int, required=True)
    output.add_json_flag(d)
    d.set_defaults(func=_run_decrypt)
    w = commands.add_parser("wiener", help="attack a small private exponent")
    w.add_argument("-e", type=int, required=True)
    w.add_argument("-n", type=int, required=True)
    output.add_json_flag(w)
    w.set_defaults(func=_run_wiener)
    s = commands.add_parser("smalle", help="e-th root when the message is small")
    s.add_argument("-e", type=int, required=True)
    s.add_argument("-c", type=int, required=True)
    output.add_json_flag(s)
    s.set_defaults(func=_run_smalle)
    m = commands.add_parser("common", help="common modulus attack")
    m.add_argument("-n", type=int, required=True)
    m.add_argument("--e1", type=int, required=True)
    m.add_argument("--e2", type=int, required=True)
    m.add_argument("--c1", type=int, required=True)
    m.add_argument("--c2", type=int, required=True)
    output.add_json_flag(m)
    m.set_defaults(func=_run_common)
