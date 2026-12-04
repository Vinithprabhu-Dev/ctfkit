"""Inspect PDFs for risky features and hidden data, without parsing the whole format."""

import argparse
import re
from typing import Any

from . import output

# Names that matter in a CTF or a malware triage, and why.
RISKY = {
    b"/JavaScript": "contains JavaScript",
    b"/JS": "contains a JS action",
    b"/OpenAction": "runs an action when opened",
    b"/AA": "has additional actions (triggers)",
    b"/Launch": "can launch an external program",
    b"/EmbeddedFile": "embeds a file",
    b"/URI": "links to an external URI",
    b"/RichMedia": "embeds rich media",
    b"/XFA": "uses XFA forms",
}
_INFO_KEYS = (b"Title", b"Author", b"Subject", b"Keywords", b"Creator", b"Producer",
              b"CreationDate", b"ModDate")


def parse_version(data: bytes) -> str | None:
    match = re.match(rb"%PDF-(\d\.\d)", data[:1024])
    return match.group(1).decode() if match else None


def count_markers(data: bytes) -> dict[str, int]:
    """Count risky name tokens. Names written with #xx escapes are decoded first."""
    text = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), data)
    return {name.decode(): len(re.findall(re.escape(name) + rb"(?![A-Za-z])", text))
            for name in RISKY if re.search(re.escape(name) + rb"(?![A-Za-z])", text)}


def info_fields(data: bytes) -> dict[str, str]:
    """Pull simple literal strings from the document info dictionary."""
    fields = {}
    for key in _INFO_KEYS:
        match = re.search(rb"/" + key + rb"\s*\(((?:\\.|[^\\)])*)\)", data)
        if match:
            fields[key.decode()] = match.group(1).decode("latin-1")
    return fields


def inspect(data: bytes) -> dict[str, Any]:
    if not data.lstrip()[:5] == b"%PDF-" and parse_version(data) is None:
        raise ValueError("no %PDF header, not a PDF")
    eof_count = len(re.findall(rb"%%EOF", data))
    tail = data[data.rfind(b"%%EOF") + 5:] if eof_count else b""
    return {
        "version": parse_version(data),
        "eof_markers": eof_count,
        "trailing_bytes": len(tail.strip()),
        "objects": len(re.findall(rb"\d+\s+\d+\s+obj\b", data)),
        "encrypted": b"/Encrypt" in data,
        "info": info_fields(data),
        "markers": count_markers(data),
    }


def findings(report: dict[str, Any]) -> list[str]:
    out = []
    if report["eof_markers"] > 1:
        out.append("%d %%EOF markers: the file was updated incrementally, older versions may be recoverable"
                   % report["eof_markers"])
    if report["trailing_bytes"]:
        out.append("%d bytes after the final %%EOF" % report["trailing_bytes"])
    if report["encrypted"]:
        out.append("document is encrypted")
    for name, count in sorted(report["markers"].items()):
        out.append("%s x%d: %s" % (name, count, RISKY[name.encode()]))
    return out


def _run(args: argparse.Namespace) -> int:
    with open(args.file, "rb") as handle:
        report = inspect(handle.read())
    report["findings"] = findings(report)
    if args.json:
        output.dump(report)
        return 0
    print("PDF %s, %d objects" % (report["version"], report["objects"]))
    for key, value in report["info"].items():
        print("%-12s %s" % (key, value))
    for line in report["findings"]:
        print(line)
    if not report["findings"]:
        print("nothing unusual found")
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("pdfinfo", help="find JavaScript, embedded files and hidden revisions in a PDF")
    p.add_argument("file")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
