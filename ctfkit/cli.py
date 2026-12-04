"""Command line entry point. Each tool module exposes register(subparsers)."""

import argparse
import importlib
import sys

from . import __version__

# Tool modules, in the order they show up in --help.
TOOL_MODULES = [
    "encoding",
    "classical",
    "xorcrypt",
    "hashid",
    "hashing",
    "entropy",
    "binstrings",
    "jwt",
    "magic",
    "portscan",
    "passcheck",
    "freq",
    "hexdump",
    "morse",
    "bacon",
    "transposition",
    "pngchunks",
    "appended",
    "exif",
    "lsb",
    "headeraudit",
    "completion",
    "rsa",
    "cyclic",
    "convert",
    "unwrap",
    "zipinfo",
    "pdfinfo",
    "grids",
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctfkit",
        description="A dependency-free toolkit for CTF players and security students.",
    )
    parser.add_argument("--version", action="version", version="ctfkit " + __version__)
    sub = parser.add_subparsers(dest="command", metavar="<command>")
    for name in TOOL_MODULES:
        importlib.import_module("ctfkit." + name).register(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    try:
        return args.func(args) or 0
    except (ValueError, OSError) as exc:
        print("ctfkit: error: %s" % exc, file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0
