"""Decode and sanity-check JSON Web Tokens. Signatures are never verified."""

import base64
import binascii
import json
import time


def _b64url(part):
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (binascii.Error, ValueError):
        raise ValueError("token part is not valid base64url")


def decode(token):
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


def audit(header, payload, signature, now=None):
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


def _run(args):
    header, payload, signature = decode(args.token)
    print("header:  %s" % json.dumps(header, sort_keys=True))
    print("payload: %s" % json.dumps(payload, sort_keys=True))
    print("signature: %d bytes" % len(signature))
    for warning in audit(header, payload, signature):
        print("warning: %s" % warning)
    return 0


def register(sub):
    p = sub.add_parser("jwt", help="decode a JWT and flag common weaknesses")
    p.add_argument("token")
    p.set_defaults(func=_run)
