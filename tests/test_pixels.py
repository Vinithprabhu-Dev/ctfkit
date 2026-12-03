import struct
import unittest
import zlib

from ctfkit import pixels
from tests.pngfixtures import chunk, make_png


def make_bmp(width, height, rgb_rows):
    """rgb_rows are top-down rows of (r, g, b) tuples."""
    stride = (width * 3 + 3) & ~3
    body = b""
    for row in reversed(rgb_rows):
        line = b"".join(bytes((b, g, r)) for r, g, b in row)
        body += line + b"\x00" * (stride - len(line))
    header = b"BM" + struct.pack("<IHHI", 54 + len(body), 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(body), 2835, 2835, 0, 0)
    return header + dib + body


class PngDecodeTests(unittest.TestCase):
    def test_rgb_roundtrip(self):
        rows = [bytes([1, 2, 3, 4, 5, 6]), bytes([7, 8, 9, 10, 11, 12])]
        img = pixels.decode_png(make_png(2, 2, rows))
        self.assertEqual((img.width, img.height, img.channels), (2, 2, 3))
        self.assertEqual([bytes(r) for r in img.rows], rows)

    def test_gray_and_rgba(self):
        self.assertEqual(pixels.decode_png(make_png(2, 1, [b"\x05\x06"], color_type=0)).channels, 1)
        self.assertEqual(pixels.decode_png(make_png(1, 1, [b"\x01\x02\x03\x04"], color_type=6)).channels, 4)

    def test_sub_up_average_paeth_filters(self):
        rows = [bytes([10, 20, 30, 40, 50, 60]), bytes([11, 22, 33, 44, 55, 66]),
                bytes([90, 80, 70, 60, 50, 40])]
        for ftype in (1, 2, 3, 4):
            raw = b""
            prev = bytes(6)
            for row in rows:
                filt = bytearray()
                for i, value in enumerate(row):
                    left = row[i - 3] if i >= 3 else 0
                    up = prev[i]
                    upleft = prev[i - 3] if i >= 3 else 0
                    pred = {1: left, 2: up, 3: (left + up) >> 1, 4: pixels._paeth(left, up, upleft)}[ftype]
                    filt.append((value - pred) & 255)
                raw += bytes([ftype]) + bytes(filt)
                prev = row
            ihdr = struct.pack(">IIBBBBB", 2, 3, 8, 2, 0, 0, 0)
            png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
                   + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
            self.assertEqual([bytes(r) for r in pixels.decode_png(png).rows], rows, "filter %d" % ftype)

    def test_unsupported_depth(self):
        ihdr = struct.pack(">IIBBBBB", 1, 1, 16, 2, 0, 0, 0)
        png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
               + chunk(b"IDAT", zlib.compress(b"\x00" * 7)) + chunk(b"IEND", b""))
        with self.assertRaises(ValueError):
            pixels.decode_png(png)


class BmpDecodeTests(unittest.TestCase):
    def test_rows_are_top_down_rgb(self):
        top = [(1, 2, 3), (4, 5, 6), (7, 8, 9)]
        bottom = [(10, 11, 12), (13, 14, 15), (16, 17, 18)]
        img = pixels.decode_bmp(make_bmp(3, 2, [top, bottom]))
        self.assertEqual(bytes(img.rows[0]), bytes([1, 2, 3, 4, 5, 6, 7, 8, 9]))
        self.assertEqual(bytes(img.rows[1]), bytes([10, 11, 12, 13, 14, 15, 16, 17, 18]))

    def test_not_a_bmp(self):
        with self.assertRaises(ValueError):
            pixels.decode_bmp(b"PNG")

    def test_load_dispatches_on_signature(self):
        self.assertEqual(pixels.load(make_png(1, 1, [b"\x01\x02\x03"])).width, 1)
        with self.assertRaises(ValueError):
            pixels.load(b"GIF89a")


if __name__ == "__main__":
    unittest.main()
