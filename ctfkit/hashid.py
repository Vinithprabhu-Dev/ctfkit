"""Identify likely hash types from format and length."""

import argparse
import re

from . import output

_HEX = re.compile(r"^[0-9a-fA-F]+$")

_PREFIXED = [
    (re.compile(r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$"), ["bcrypt"]),
    (re.compile(r"^\$1\$[^$]{0,8}\$[./A-Za-z0-9]{22}$"), ["md5crypt"]),
    (re.compile(r"^\$apr1\$[^$]{0,8}\$[./A-Za-z0-9]{22}$"), ["Apache apr1 (md5)"]),
    (re.compile(r"^\$5\$(rounds=\d+\$)?[^$]{0,16}\$[./A-Za-z0-9]{43}$"), ["sha256crypt"]),
    (re.compile(r"^\$6\$(rounds=\d+\$)?[^$]{0,16}\$[./A-Za-z0-9]{86}$"), ["sha512crypt"]),
    (re.compile(r"^\$argon2(id|i|d)\$"), ["argon2"]),
    (re.compile(r"^\$P\$[./A-Za-z0-9]{31}$"), ["phpass (WordPress/phpBB)"]),
    (re.compile(r"^\*[0-9A-F]{40}$"), ["MySQL 4.1+ (sha1 of sha1)"]),
]

_BY_LENGTH = {
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b"],
}


def identify(value: str) -> list[str]:
    """Return a list of likely hash names, most likely first."""
    value = value.strip()
    for pattern, names in _PREFIXED:
        if pattern.match(value):
            return list(names)
    if _HEX.match(value):
        return list(_BY_LENGTH.get(len(value), []))
    return []


def _run(args: argparse.Namespace) -> int:
    if args.json:
        output.dump({v: identify(v) for v in args.hashes})
        return 0
    for value in args.hashes:
        names = identify(value)
        print("%s: %s" % (value, ", ".join(names) if names else "unknown"))
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("hashid", help="guess the type of a hash")
    p.add_argument("hashes", nargs="+")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
