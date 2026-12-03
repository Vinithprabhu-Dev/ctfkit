import unittest

from ctfkit import lsb, pixels
from tests.pngfixtures import make_png


def embed(message, width, height, channels=3):
    """Hide message bytes MSB-first in the low bits of a gradient test image."""
    stream = []
    for byte in message:
        stream.extend((byte >> i) & 1 for i in range(7, -1, -1))
    stream += [0] * (width * height * channels)
    rows = []
    k = 0
    for y in range(height):
        row = bytearray()
        for x in range(width):
            for c in range(channels):
                value = (x * 37 + y * 11 + c * 90) & 0xFF
                value = (value & ~1) | stream[k]
                k += 1
                row.append(value)
        rows.append(bytes(row))
    return rows


class LsbTests(unittest.TestCase):
    def test_extracts_hidden_text_from_png(self):
        rows = embed(b"flag{lsb_works}", 10, 10)
        image = pixels.decode_png(make_png(10, 10, rows))
        self.assertTrue(lsb.extract(image).startswith(b"flag{lsb_works}"))

    def test_scan_helper_finds_text(self):
        image = pixels.decode_png(make_png(10, 10, embed(b"hello there", 10, 10)))
        self.assertEqual(lsb.printable_prefix(lsb.extract(image))[:11], "hello there")

    def test_single_channel(self):
        rows = embed(b"AB", 8, 8, channels=3)
        image = pixels.decode_png(make_png(8, 8, rows))
        # One bit per pixel from one channel: 64 pixels make 8 bytes.
        self.assertEqual(len(lsb.extract(image, channels="r")), 8)

    def test_lsb_first_packing_reverses_bits(self):
        image = pixels.Image(8, 1, 1, [bytearray([1, 0, 0, 0, 0, 0, 0, 0])])
        self.assertEqual(lsb.extract(image, "r"), b"\x80")
        self.assertEqual(lsb.extract(image, "r", lsb_first=True), b"\x01")

    def test_column_major_order(self):
        image = pixels.Image(2, 2, 1, [bytearray([1, 0]), bytearray([1, 0])])
        # Column-major reads (0,0),(0,1),(1,0),(1,1): 1,1,0,0
        bits = list(lsb._bit_stream(image, "r", 1, True))
        self.assertEqual(bits, [1, 1, 0, 0])

    def test_missing_alpha_channel(self):
        image = pixels.Image(1, 1, 3, [bytearray(3)])
        with self.assertRaises(ValueError):
            lsb.extract(image, "rgba")

    def test_bad_arguments(self):
        image = pixels.Image(1, 1, 3, [bytearray(3)])
        with self.assertRaises(ValueError):
            lsb.extract(image, "x")
        with self.assertRaises(ValueError):
            lsb.extract(image, "r", bits=9)

    def test_printable_prefix_threshold(self):
        self.assertEqual(lsb.printable_prefix(b"ab\x00"), "")
        self.assertEqual(lsb.printable_prefix(b"abcd\x00zz"), "abcd")


if __name__ == "__main__":
    unittest.main()
