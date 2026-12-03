"""Shared helpers for machine-readable output."""

import json


def add_json_flag(parser):
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")


def dump(data):
    print(json.dumps(data, indent=2, sort_keys=True, default=_default))


def _default(value):
    if isinstance(value, bytes):
        return value.hex()
    raise TypeError("cannot serialise %r" % type(value))
