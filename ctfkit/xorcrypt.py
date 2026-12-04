"""XOR helpers: single-byte and repeating-key cracking."""

import argparse
import binascii
import sys

from . import output
from .scoring import score_text

# Score lost per key byte when ranking repeating-key guesses.
KEY_LENGTH_PENALTY = 0.03


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR data with a repeating key."""
    if not key:
        raise ValueError("key must not be empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def crack_single_byte(data: bytes, top: int = 3) -> list[tuple[int, bytes, float]]:
    """Try all 256 keys. Returns [(key, plaintext, score)] best first."""
    results = []
    for key in range(256):
        plain = bytes(b ^ key for b in data)
        results.append((key, plain, score_text(plain)))
    results.sort(key=lambda item: item[2], reverse=True)
    return results[:top]


def hamming(a: bytes, b: bytes) -> int:
    """Number of differing bits between two equal-length byte strings."""
    if len(a) != len(b):
        raise ValueError("inputs must be the same length")
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def guess_key_sizes(data: bytes, max_size: int = 40, top: int = 3) -> list[int]:
    """Rank likely key sizes by normalised Hamming distance between blocks.

    Every pair of neighbouring blocks is compared, which stays reliable on
    short inputs where comparing only the first few blocks does not.
    """
    scored = []
    for size in range(2, min(max_size, len(data) // 4) + 1):
        blocks = [data[i:i + size] for i in range(0, len(data) - size + 1, size)]
        pairs = list(zip(blocks, blocks[1:]))
        dist = sum(hamming(x, y) for x, y in pairs) / len(pairs) / size
        scored.append((size, dist))
    scored.sort(key=lambda item: item[1])
    return [size for size, _ in scored[:top]]


def _shortest_period(key: bytes) -> bytes:
    """Reduce a key like ICEICE to ICE."""
    for size in range(1, len(key) // 2 + 1):
        if len(key) % size == 0 and key[:size] * (len(key) // size) == key:
            return key[:size]
    return key


def crack_repeating_key(data: bytes, max_size: int = 40) -> tuple[bytes, bytes]:
    """Recover a repeating XOR key. Returns (key, plaintext).

    Long key guesses overfit short inputs and can outscore the true key, so
    each candidate loses a small amount of score per key byte.
    """
    candidates = []
    for size in guess_key_sizes(data, max_size, top=8):
        key_bytes = bytearray()
        for i in range(size):
            column = data[i::size]
            key_bytes.append(crack_single_byte(column, top=1)[0][0])
        reduced = _shortest_period(bytes(key_bytes))
        plain = xor_bytes(data, reduced)
        candidates.append((reduced, plain, score_text(plain)))
    if not candidates:
        raise ValueError("input too short to crack")
    key, plain, _ = max(candidates, key=lambda c: c[2] - KEY_LENGTH_PENALTY * len(c[0]))
    return key, plain


def _read_input(args: argparse.Namespace) -> bytes:
    if args.hex:
        return binascii.unhexlify(args.hex.replace(" ", ""))
    if args.file:
        with open(args.file, "rb") as handle:
            return handle.read()
    return sys.stdin.buffer.read()


def _run_xor(args: argparse.Namespace) -> int:
    data = _read_input(args)
    if args.crack:
        key, plain = crack_repeating_key(data)
        if args.json:
            output.dump({
                "key": key.decode("latin-1"),
                "key_hex": key.hex(),
                "plaintext": plain.decode("latin-1"),
            })
            return 0
        print("key: %r (%s)" % (key.decode("latin-1"), key.hex()))
        print(plain.decode("latin-1"))
        return 0
    if args.single:
        results = crack_single_byte(data)
        if args.json:
            output.dump({"candidates": [
                {"key": "0x%02x" % key, "score": score, "plaintext": plain.decode("latin-1")}
                for key, plain, score in results
            ]})
            return 0
        for key_byte, plain, score in results:
            print("0x%02x  %6.2f  %s" % (key_byte, score, plain.decode("latin-1")))
        return 0
    if not args.key:
        raise ValueError("give --key, --single or --crack")
    out = xor_bytes(data, args.key.encode("utf-8"))
    sys.stdout.buffer.write(out)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("xor", help="XOR with a key, or crack single-byte and repeating-key XOR")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--hex", help="input as hex")
    src.add_argument("--file", help="input file (default: stdin)")
    p.add_argument("-k", "--key", help="key to XOR with")
    p.add_argument("--single", action="store_true", help="crack single-byte XOR")
    p.add_argument("--crack", action="store_true", help="crack repeating-key XOR")
    output.add_json_flag(p)
    p.set_defaults(func=_run_xor)
