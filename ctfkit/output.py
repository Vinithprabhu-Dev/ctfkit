"""Shared helpers for machine-readable output."""

import argparse
import json
import sys
from typing import Any


def read_text_arg(args: argparse.Namespace) -> str:
    """Read the positional text argument, or stdin when it is omitted or '-'."""
    text = getattr(args, "text", None)
    if text is None or text == "-":
        return sys.stdin.read()
    return text


def add_json_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")


def dump(data: Any) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, default=_default))


def _default(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    raise TypeError("cannot serialise %r" % type(value))
