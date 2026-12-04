"""Identify file types from their magic bytes."""

import argparse

from . import output

SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", 0, "PNG image"),
    (b"\xff\xd8\xff", 0, "JPEG image"),
    (b"GIF87a", 0, "GIF image"),
    (b"GIF89a", 0, "GIF image"),
    (b"%PDF-", 0, "PDF document"),
    (b"PK\x03\x04", 0, "ZIP archive (also docx, xlsx, jar, apk)"),
    (b"\x1f\x8b", 0, "gzip data"),
    (b"BZh", 0, "bzip2 data"),
    (b"\xfd7zXZ\x00", 0, "xz data"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive"),
    (b"Rar!\x1a\x07", 0, "RAR archive"),
    (b"\x7fELF", 0, "ELF executable"),
    (b"MZ", 0, "DOS/Windows executable (PE)"),
    (b"\xca\xfe\xba\xbe", 0, "Java class or Mach-O fat binary"),
    (b"SQLite format 3\x00", 0, "SQLite database"),
    (b"ID3", 0, "MP3 audio with ID3 tag"),
    (b"OggS", 0, "Ogg container"),
    (b"fLaC", 0, "FLAC audio"),
    (b"RIFF", 0, "RIFF container (WAV, AVI, WebP)"),
    (b"ftyp", 4, "ISO media (MP4, MOV, HEIC)"),
    (b"ustar", 257, "tar archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "OLE2 document (old Office formats)"),
    (b"\x00asm", 0, "WebAssembly module"),
    (b"#!", 0, "script with a shebang"),
]


def identify(data: bytes) -> list[str]:
    """Return descriptions of every signature that matches."""
    return [name for sig, offset, name in SIGNATURES if data[offset:offset + len(sig)] == sig]


def _run(args: argparse.Namespace) -> int:
    results = {}
    for path in args.files:
        with open(path, "rb") as handle:
            head = handle.read(512)
        matches = identify(head)
        results[path] = matches
        if args.json:
            continue
        print("%s: %s" % (path, "; ".join(matches) if matches else "unknown"))
    if args.json:
        output.dump(results)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("filetype", help="identify files by magic bytes")
    p.add_argument("files", nargs="+")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
