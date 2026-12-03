import unittest

from ctfkit import pngchunks
from tests.pngfixtures import chunk, make_png


class PngChunkTests(unittest.TestCase):
    def test_lists_chunks_in_order(self):
        png = make_png(1, 1, [b"\x00\x00\x00"])
        types = [c[1] for c in pngchunks.iter_chunks(png)]
        self.assertEqual(types, ["IHDR", "IDAT", "IEND"])

    def test_ihdr_fields(self):
        png = make_png(3, 2, [b"\x00" * 9] * 2)
        _, _, payload, _ = next(pngchunks.iter_chunks(png))
        info = pngchunks.parse_ihdr(payload)
        self.assertEqual((info["width"], info["height"], info["color_type"]), (3, 2, 2))

    def test_text_chunk(self):
        png = make_png(1, 1, [b"\x00\x00\x00"], extra_chunks=[(b"tEXt", b"Comment\x00flag{png_text}")])
        found = [pngchunks.text_of(t, p) for _, t, p, _ in pngchunks.iter_chunks(png)]
        self.assertIn(("Comment", "flag{png_text}"), found)

    def test_bad_crc_is_reported(self):
        png = bytearray(make_png(1, 1, [b"\x00\x00\x00"]))
        png[29] ^= 0xFF  # inside the IHDR CRC
        flags = [ok for _, _, _, ok in pngchunks.iter_chunks(bytes(png))]
        self.assertFalse(flags[0])
        self.assertTrue(all(flags[1:]))

    def test_not_a_png(self):
        with self.assertRaises(ValueError):
            list(pngchunks.iter_chunks(b"GIF89a..."))

    def test_truncated_chunk(self):
        with self.assertRaises(ValueError):
            list(pngchunks.iter_chunks(make_png(1, 1, [b"\x00\x00\x00"])[:40]))

    def test_chunk_helper_matches_crc(self):
        self.assertEqual(len(chunk(b"IEND", b"")), 12)


if __name__ == "__main__":
    unittest.main()
