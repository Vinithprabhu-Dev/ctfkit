"""Peel off layers of encoding until the text stops changing."""

import argparse
import html

from . import encoding
from . import output
from .scoring import score_text

MAX_LAYERS = 12
ENGLISH_SCORE = 5.0


def _candidates(text: str) -> list[tuple[str, str]]:
    """Return [(scheme, decoded_text)] for every way to decode this layer."""
    found = []
    readable = score_text(text) >= ENGLISH_SCORE
    for scheme, raw in encoding.decode_auto(text):
        decoded = raw.decode("utf-8")
        # rot13 maps English to English and back, so skip it on text that already reads fine.
        if scheme == "rot13" and readable:
            continue
        if decoded != text:
            found.append((scheme, decoded))
    unescaped = html.unescape(text)
    if unescaped != text:
        found.append(("html", unescaped))
    return found


def unwrap(text: str, max_layers: int = MAX_LAYERS) -> tuple[str, list[str]]:
    """Decode repeatedly. Returns (final_text, [schemes used in order]).

    At each layer the most English-looking result wins. Stops when nothing
    decodes to printable text, or when the text looks like a CTF flag.
    """
    layers: list[str] = []
    for _ in range(max_layers):
        if "{" in text and text.rstrip().endswith("}") and layers:
            break
        options = _candidates(text.strip())
        if not options:
            break
        scheme, text = max(options, key=lambda item: score_text(item[1]))
        layers.append(scheme)
    return text, layers


def _run(args: argparse.Namespace) -> int:
    text, layers = unwrap(output.read_text_arg(args).strip(), args.max_layers)
    if not layers:
        if args.json:
            output.dump({"layers": [], "result": None})
        else:
            print("nothing to decode")
        return 1
    if args.json:
        output.dump({"layers": layers, "result": text})
        return 0
    print("layers: %s" % " -> ".join(layers))
    print(text)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("unwrap", help="decode nested encodings automatically")
    p.add_argument("text", nargs="?", help="text, or stdin when omitted")
    p.add_argument("--max-layers", type=int, default=MAX_LAYERS)
    output.add_json_flag(p)
    p.set_defaults(func=_run)
