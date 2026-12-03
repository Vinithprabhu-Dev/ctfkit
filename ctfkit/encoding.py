"""Encode and decode the formats that show up in CTF challenges."""

import base64
import binascii
import codecs
import urllib.parse

from .scoring import score_text

SCHEMES = ("base64", "base32", "hex", "url", "rot13", "binary")


def _is_printable(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return len(text) > 0 and all(c.isprintable() or c in "\n\r\t" for c in text)


def encode(scheme, data):
    """Encode bytes and return a str."""
    if scheme == "base64":
        return base64.b64encode(data).decode("ascii")
    if scheme == "base32":
        return base64.b32encode(data).decode("ascii")
    if scheme == "hex":
        return binascii.hexlify(data).decode("ascii")
    if scheme == "url":
        return urllib.parse.quote_from_bytes(data, safe="")
    if scheme == "rot13":
        return codecs.encode(data.decode("utf-8"), "rot13")
    if scheme == "binary":
        return " ".join(format(b, "08b") for b in data)
    raise ValueError("unknown scheme: %s" % scheme)


def decode(scheme, text):
    """Decode a str and return bytes."""
    text = text.strip()
    if scheme == "base64":
        padded = text + "=" * (-len(text) % 4)
        return base64.b64decode(padded, validate=False)
    if scheme == "base32":
        padded = text.upper() + "=" * (-len(text) % 8)
        return base64.b32decode(padded)
    if scheme == "hex":
        cleaned = text.replace(" ", "").replace(":", "")
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        return binascii.unhexlify(cleaned)
    if scheme == "url":
        return urllib.parse.unquote_to_bytes(text)
    if scheme == "rot13":
        return codecs.decode(text, "rot13").encode("utf-8")
    if scheme == "binary":
        bits = text.replace(" ", "")
        if len(bits) % 8 or set(bits) - {"0", "1"}:
            raise ValueError("binary input must be groups of 8 bits")
        return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    raise ValueError("unknown scheme: %s" % scheme)


def decode_auto(text):
    """Try every scheme and return [(scheme, bytes)] for printable results."""
    results = []
    for scheme in SCHEMES:
        try:
            out = decode(scheme, text)
        except (ValueError, binascii.Error):
            continue
        if scheme != "rot13" and out == text.encode("utf-8"):
            continue
        if not _is_printable(out):
            continue
        # rot13 turns any text into other printable text, so only keep it
        # when the result actually reads like English.
        if scheme == "rot13" and score_text(out) < 5.0:
            continue
        results.append((scheme, out))
    return results


def _run_encode(args):
    print(encode(args.scheme, args.text.encode("utf-8")))


def _run_decode(args):
    if args.scheme == "auto":
        found = decode_auto(args.text)
        if not found:
            print("ctfkit: no scheme produced printable output")
            return 1
        for scheme, out in found:
            print("[%s] %s" % (scheme, out.decode("utf-8")))
        return 0
    out = decode(args.scheme, args.text)
    try:
        print(out.decode("utf-8"))
    except UnicodeDecodeError:
        print(out.hex())


def register(sub):
    enc = sub.add_parser("encode", help="encode text (base64, base32, hex, url, rot13, binary)")
    enc.add_argument("scheme", choices=SCHEMES)
    enc.add_argument("text")
    enc.set_defaults(func=_run_encode)
    dec = sub.add_parser("decode", help="decode text, or guess the scheme with 'auto'")
    dec.add_argument("scheme", choices=SCHEMES + ("auto",))
    dec.add_argument("text")
    dec.set_defaults(func=_run_decode)
