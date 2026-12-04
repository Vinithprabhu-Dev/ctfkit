"""Decode PNG and BMP images to raw pixel rows, standard library only."""

import struct
import zlib

from .pngchunks import iter_chunks

_CHANNELS = {0: 1, 2: 3, 6: 4}


class Image:
    def __init__(self, width: int, height: int, channels: int, rows: list[bytearray]) -> None:
        self.width = width
        self.height = height
        self.channels = channels
        self.rows = rows  # list of bytearray, width * channels each


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def _unfilter(raw: bytes, width: int, height: int, bpp: int) -> list[bytearray]:
    stride = width * bpp
    rows = []
    prev = bytearray(stride)
    pos = 0
    for _ in range(height):
        ftype = raw[pos]
        line = bytearray(raw[pos + 1:pos + 1 + stride])
        pos += 1 + stride
        if len(line) != stride:
            raise ValueError("PNG pixel data is shorter than the header says")
        if ftype == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 255
        elif ftype == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 255
        elif ftype == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 255
        elif ftype == 4:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                upleft = prev[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + _paeth(left, prev[i], upleft)) & 255
        elif ftype != 0:
            raise ValueError("unknown PNG filter type %d" % ftype)
        rows.append(line)
        prev = line
    return rows


def decode_png(data: bytes) -> Image:
    """Decode 8-bit grayscale, RGB or RGBA non-interlaced PNGs."""
    header = None
    idat = bytearray()
    for _, ctype, payload, _ in iter_chunks(data):
        if ctype == "IHDR":
            header = struct.unpack(">IIBBBBB", payload)
        elif ctype == "IDAT":
            idat += payload
    if header is None:
        raise ValueError("PNG has no IHDR chunk")
    width, height, depth, color, _, _, interlace = header
    if depth != 8 or color not in _CHANNELS or interlace:
        raise ValueError("only 8-bit gray, RGB and RGBA non-interlaced PNGs are supported")
    channels = _CHANNELS[color]
    rows = _unfilter(zlib.decompress(bytes(idat)), width, height, channels)
    return Image(width, height, channels, rows)


def decode_bmp(data: bytes) -> Image:
    """Decode uncompressed 24-bit and 32-bit BMP files."""
    if data[:2] != b"BM":
        raise ValueError("not a BMP file")
    offset = struct.unpack("<I", data[10:14])[0]
    width, height, _planes, bits, compression = struct.unpack("<iiHHI", data[18:34])
    if bits not in (24, 32) or compression != 0:
        raise ValueError("only uncompressed 24-bit and 32-bit BMP files are supported")
    bottom_up = height > 0
    height = abs(height)
    channels = bits // 8
    stride = (width * channels + 3) & ~3
    rows = []
    for y in range(height):
        start = offset + y * stride
        line = bytearray(data[start:start + width * channels])
        if len(line) != width * channels:
            raise ValueError("BMP pixel data is shorter than the header says")
        # BMP stores B, G, R(, A). Swap to R, G, B(, A) to match PNG.
        for i in range(0, len(line), channels):
            line[i], line[i + 2] = line[i + 2], line[i]
        rows.append(line)
    if bottom_up:
        rows.reverse()
    return Image(width, height, channels, rows)


def load(data: bytes) -> Image:
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return decode_png(data)
    if data[:2] == b"BM":
        return decode_bmp(data)
    raise ValueError("unsupported image format (need PNG or BMP)")


def encode_png(image: Image) -> bytes:
    """Write an Image as an 8-bit non-interlaced PNG (filter type 0 on every row)."""
    color = {1: 0, 3: 2, 4: 6}[image.channels]
    ihdr = struct.pack(">IIBBBBB", image.width, image.height, 8, color, 0, 0, 0)
    raw = b"".join(b"\x00" + bytes(row) for row in image.rows)

    def chunk(ctype: bytes, payload: bytes) -> bytes:
        return (struct.pack(">I", len(payload)) + ctype + payload
                + struct.pack(">I", zlib.crc32(ctype + payload)))

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
