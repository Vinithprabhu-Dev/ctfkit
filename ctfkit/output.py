"""Shared helpers for machine-readable output."""

import argparse
import json
from typing import Any


def add_json_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")


def dump(data: Any) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, default=_default))


def _default(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    raise TypeError("cannot serialise %r" % type(value))
