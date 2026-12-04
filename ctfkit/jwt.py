"""Decode and sanity-check JSON Web Tokens. Signatures are never verified."""

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import time
from typing import Any

from . import output


def _b64url(part: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (binascii.Error, ValueError):
        raise ValueError("token part is not valid base64url")


def decode(token: str) -> tuple[Any, Any, bytes]:
    """Return (header, payload, signature_bytes). Raises ValueError if malformed."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("a JWT has three dot-separated parts, got %d" % len(parts))
    try:
        header = json.loads(_b64url(parts[0]))
        payload = json.loads(_b64url(parts[1]))
    except json.JSONDecodeError:
        raise ValueError("header or payload is not valid JSON")
    return header, payload, _b64url(parts[2]) if parts[2] else b""


def audit(header: Any, payload: Any, signature: bytes, now: float | None = None) -> list[str]:
    """Return a list of human-readable warnings about the token."""
    now = time.time() if now is None else now
    warnings = []
    alg = str(header.get("alg", "")).lower()
    if alg in ("", "none"):
        warnings.append("alg is none: the token is unsigned")
    if alg == "hs256" and not signature:
        warnings.append("HS256 token with an empty signature")
    if alg.startswith("hs"):
        warnings.append("HMAC token: a weak secret can be brute forced offline")
    if "exp" not in payload:
        warnings.append("no exp claim: the token never expires")
    elif isinstance(payload["exp"], (int, float)) and payload["exp"] < now:
        warnings.append("token expired %d seconds ago" % (now - payload["exp"]))
    if isinstance(payload.get("nbf"), (int, float)) and payload["nbf"] > now:
        warnings.append("token is not valid yet (nbf is in the future)")
    if "kid" in header:
        warnings.append("kid header present: check it for injection or path traversal")
    if "jku" in header or "x5u" in header:
        warnings.append("jku/x5u header present: check which key URLs the server trusts")
    return warnings


_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def signing_input(token: str) -> bytes:
    """The 'header.payload' part that the signature covers."""
    return token.strip().rsplit(".", 1)[0].encode("ascii")


def check_secret(token: str, secret: bytes) -> bool:
    """True if `secret` (bytes) produces the token's HMAC signature."""
    header, _, signature = decode(token)
    digest = _HMAC_ALGS.get(str(header.get("alg", "")).upper())
    if digest is None:
        raise ValueError("only HS256, HS384 and HS512 tokens can be brute forced")
    expected = hmac.new(secret, signing_input(token), digest).digest()
    return hmac.compare_digest(expected, signature)


def crack_secret(token: str, wordlist_path: str) -> str | None:
    """Return the secret from the wordlist that signs the token, or None."""
    with open(wordlist_path, "rb") as handle:
        for line in handle:
            word = line.rstrip(b"\r\n")
            if check_secret(token, word):
                return word.decode("utf-8", errors="replace")
    return None


def _run_crack(args: argparse.Namespace) -> int:
    secret = crack_secret(args.token, args.wordlist)
    if secret is None:
        print("secret not in %s" % args.wordlist)
        return 1
    print("secret: %s" % secret)
    return 0


def _run(args: argparse.Namespace) -> int:
    header, payload, signature = decode(args.token)
    if args.json:
        output.dump({"header": header, "payload": payload,
                     "signature_bytes": len(signature),
                     "warnings": audit(header, payload, signature)})
        return 0
    print("header:  %s" % json.dumps(header, sort_keys=True))
    print("payload: %s" % json.dumps(payload, sort_keys=True))
    print("signature: %d bytes" % len(signature))
    for warning in audit(header, payload, signature):
        print("warning: %s" % warning)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("jwt", help="decode a JWT and flag common weaknesses")
    p.add_argument("token")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
    c = sub.add_parser("jwtcrack", help="brute force an HS256/384/512 JWT secret with a wordlist")
    c.add_argument("token")
    c.add_argument("wordlist")
    c.set_defaults(func=_run_crack)
