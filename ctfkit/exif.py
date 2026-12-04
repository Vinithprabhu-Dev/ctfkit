"""Read EXIF metadata from JPEG files, including GPS coordinates."""

import argparse
import struct
from typing import Any

from . import output

TAGS = {
    0x010F: "Make", 0x0110: "Model", 0x0112: "Orientation", 0x0131: "Software",
    0x0132: "DateTime", 0x013B: "Artist", 0x8298: "Copyright",
    0x9003: "DateTimeOriginal", 0x010E: "ImageDescription", 0xA430: "OwnerName",
    0xA431: "BodySerialNumber", 0xA434: "LensModel",
}
_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1}
_GPS_TAGS = {1: "GPSLatitudeRef", 2: "GPSLatitude", 3: "GPSLongitudeRef", 4: "GPSLongitude"}


def find_exif(data: bytes) -> bytes | None:
    """Return the TIFF block inside the JPEG's APP1 Exif segment, or None."""
    if data[:2] != b"\xff\xd8":
        raise ValueError("not a JPEG file")
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker in (0xD9, 0xDA):
            break
        (length,) = struct.unpack(">H", data[pos + 2:pos + 4])
        segment = data[pos + 4:pos + 2 + length]
        if marker == 0xE1 and segment[:6] == b"Exif\x00\x00":
            return segment[6:]
        pos += 2 + length
    return None


def _read_ifd(tiff: bytes, offset: int, endian: str) -> dict[int, Any]:
    entries = {}
    (count,) = struct.unpack(endian + "H", tiff[offset:offset + 2])
    for i in range(count):
        base = offset + 2 + i * 12
        tag, typ, n = struct.unpack(endian + "HHI", tiff[base:base + 8])
        size = _TYPE_SIZE.get(typ, 1) * n
        raw = tiff[base + 8:base + 12]
        if size > 4:
            (ptr,) = struct.unpack(endian + "I", raw)
            raw = tiff[ptr:ptr + size]
        entries[tag] = _decode_value(typ, n, raw[:size], endian)
    return entries


def _decode_value(typ: int, n: int, raw: bytes, endian: str) -> Any:
    if typ == 2:
        return raw.split(b"\x00")[0].decode("latin-1")
    if typ == 3:
        vals = struct.unpack(endian + "%dH" % n, raw[:2 * n])
    elif typ == 4:
        vals = struct.unpack(endian + "%dI" % n, raw[:4 * n])
    elif typ == 5:
        nums = struct.unpack(endian + "%dI" % (2 * n), raw[:8 * n])
        vals = tuple(nums[i] / nums[i + 1] if nums[i + 1] else 0.0 for i in range(0, len(nums), 2))
    else:
        vals = tuple(raw[:n])
    return vals[0] if len(vals) == 1 else vals


def _to_degrees(dms: Any, ref: str) -> float:
    degrees = dms[0] + dms[1] / 60.0 + dms[2] / 3600.0
    return -degrees if ref in ("S", "W") else degrees


def parse(data: bytes) -> dict[str, Any]:
    """Return a dict of tag names to values. Adds 'GPS' as (lat, lon) when present."""
    tiff = find_exif(data)
    if tiff is None:
        return {}
    endian = {b"II": "<", b"MM": ">"}.get(tiff[:2])
    if endian is None:
        raise ValueError("bad EXIF byte order marker")
    (ifd0,) = struct.unpack(endian + "I", tiff[4:8])
    entries = _read_ifd(tiff, ifd0, endian)
    result = {TAGS[t]: v for t, v in entries.items() if t in TAGS}
    sub = entries.get(0x8769)
    if sub:
        result.update({TAGS[t]: v for t, v in _read_ifd(tiff, sub, endian).items() if t in TAGS})
    gps_ptr = entries.get(0x8825)
    if gps_ptr:
        gps = _read_ifd(tiff, gps_ptr, endian)
        if all(k in gps for k in (1, 2, 3, 4)):
            result["GPS"] = (_to_degrees(gps[2], gps[1]), _to_degrees(gps[4], gps[3]))
    return result


def _run(args: argparse.Namespace) -> int:
    with open(args.file, "rb") as handle:
        info = parse(handle.read())
    if args.json:
        output.dump(info)
        return 0 if info else 1
    if not info:
        print("no EXIF data")
        return 1
    for key, value in info.items():
        if key == "GPS":
            print("GPS: %.6f, %.6f  https://www.openstreetmap.org/?mlat=%.6f&mlon=%.6f" % (value + value))
        else:
            print("%s: %s" % (key, value))
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("exif", help="read JPEG EXIF metadata and GPS position")
    p.add_argument("file")
    output.add_json_flag(p)
    p.set_defaults(func=_run)
