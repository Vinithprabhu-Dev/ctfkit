"""Morse code encoder and decoder."""

import argparse

from . import output

_TABLE = {
    "a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.",
    "g": "--.", "h": "....", "i": "..", "j": ".---", "k": "-.-", "l": ".-..",
    "m": "--", "n": "-.", "o": "---", "p": ".--.", "q": "--.-", "r": ".-.",
    "s": "...", "t": "-", "u": "..-", "v": "...-", "w": ".--", "x": "-..-",
    "y": "-.--", "z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--",
    "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
    ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
    '"': ".-..-.", "$": "...-..-", "@": ".--.-.",
}
_REVERSE = {code: ch for ch, code in _TABLE.items()}


def encode(text: str) -> str:
    """Letters are separated by a space, words by ' / '."""
    words = []
    for word in text.lower().split():
        try:
            words.append(" ".join(_TABLE[ch] for ch in word))
        except KeyError as exc:
            raise ValueError("no Morse code for %s" % exc)
    return " / ".join(words)


def decode(code: str) -> str:
    """Accepts '/' or three spaces between words. Dots may be written as '.' or '·'."""
    code = code.replace("\u00b7", ".").replace("_", "-").strip()
    words = []
    for chunk in code.replace("   ", " / ").split("/"):
        letters = []
        for symbol in chunk.split():
            if symbol not in _REVERSE:
                raise ValueError("unknown Morse symbol: %s" % symbol)
            letters.append(_REVERSE[symbol])
        if letters:
            words.append("".join(letters))
    return " ".join(words)


def _run(args: argparse.Namespace) -> None:
    text = output.read_text_arg(args)
    result = decode(text) if args.decode else encode(text)
    if args.json:
        output.dump({"mode": "decode" if args.decode else "encode", "result": result})
        return
    print(result)


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("morse", help="Morse code encode and decode")
    p.add_argument("text", nargs="?", help="text, or stdin when omitted")
    p.add_argument("-d", "--decode", action="store_true")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
