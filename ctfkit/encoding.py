"""Encode and decode the formats that show up in CTF challenges."""

import argparse
import base64
import binascii
import codecs
import urllib.parse

from . import output

from .scoring import score_text

SCHEMES = ("base64", "base32", "base58", "base85", "hex", "url", "rot13", "binary")

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    zeros = len(data) - len(data.lstrip(b"\x00"))
    num = int.from_bytes(data, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = _B58[rem] + out
    return "1" * zeros + out


def _b58decode(text: str) -> bytes:
    zeros = len(text) - len(text.lstrip("1"))
    num = 0
    for ch in text:
        idx = _B58.find(ch)
        if idx < 0:
            raise ValueError("invalid base58 character: %r" % ch)
        num = num * 58 + idx
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * zeros + body


def _is_printable(data: bytes) -> bool:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return len(text) > 0 and all(c.isprintable() or c in "\n\r\t" for c in text)


def encode(scheme: str, data: bytes) -> str:
    """Encode bytes and return a str."""
    if scheme == "base64":
        return base64.b64encode(data).decode("ascii")
    if scheme == "base32":
        return base64.b32encode(data).decode("ascii")
    if scheme == "base58":
        return _b58encode(data)
    if scheme == "base85":
        return base64.b85encode(data).decode("ascii")
    if scheme == "hex":
        return binascii.hexlify(data).decode("ascii")
    if scheme == "url":
        return urllib.parse.quote_from_bytes(data, safe="")
    if scheme == "rot13":
        return codecs.encode(data.decode("utf-8"), "rot13")
    if scheme == "binary":
        return " ".join(format(b, "08b") for b in data)
    raise ValueError("unknown scheme: %s" % scheme)


def decode(scheme: str, text: str) -> bytes:
    """Decode a str and return bytes."""
    text = text.strip()
    if scheme == "base64":
        padded = text + "=" * (-len(text) % 4)
        return base64.b64decode(padded, validate=False)
    if scheme == "base32":
        padded = text.upper() + "=" * (-len(text) % 8)
        return base64.b32decode(padded)
    if scheme == "base58":
        return _b58decode(text)
    if scheme == "base85":
        return base64.b85decode(text)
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


def decode_auto(text: str) -> list[tuple[str, bytes]]:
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


def _run_encode(args: argparse.Namespace) -> None:
    result = encode(args.scheme, output.read_text_arg(args).encode("utf-8"))
    if args.json:
        output.dump({"scheme": args.scheme, "result": result})
        return
    print(result)


def _run_decode(args: argparse.Namespace) -> int:
    text_arg = output.read_text_arg(args).strip()
    if args.scheme == "auto":
        found = decode_auto(text_arg)
        if not found:
            if args.json:
                output.dump({"found": []})
            else:
                print("ctfkit: no scheme produced printable output")
            return 1
        if args.json:
            output.dump({"found": [{"scheme": scheme, "result": out.decode("utf-8")} for scheme, out in found]})
        else:
            for scheme, out in found:
                print("[%s] %s" % (scheme, out.decode("utf-8")))
        return 0
    out = decode(args.scheme, text_arg)
    try:
        text = out.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if args.json:
        output.dump({"scheme": args.scheme, "result": text if text is not None else out.hex(), "hex": out.hex() if text is None else None})
        return 0
    print(text if text is not None else out.hex())
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    enc = sub.add_parser("encode", help="encode text (base64, base32, base58, base85, hex, url, rot13, binary)")
    enc.add_argument("scheme", choices=SCHEMES)
    enc.add_argument("text", nargs="?", help="text, or stdin when omitted")
    output.add_json_flag(enc)
    enc.set_defaults(func=_run_encode)
    dec = sub.add_parser("decode", help="decode text, or guess the scheme with 'auto'")
    dec.add_argument("scheme", choices=SCHEMES + ("auto",))
    dec.add_argument("text", nargs="?", help="text, or stdin when omitted")
    output.add_json_flag(dec)
    dec.set_defaults(func=_run_decode)
