import unittest

from ctfkit.binstrings import extract


class StringsTests(unittest.TestCase):
    def test_finds_ascii_runs(self):
        data = b"\x00\x01hello\xff\xfeworld!\x00ab\x00"
        self.assertEqual([t for _, t in extract(data)], ["hello", "world!"])

    def test_offsets(self):
        self.assertEqual(list(extract(b"\x00\x00flag{x}")), [(2, "flag{x}")])

    def test_min_length(self):
        self.assertEqual(list(extract(b"abc\x00abcd", min_length=4)), [(4, "abcd")])

    def test_wide_strings(self):
        data = b"\x00\x00" + "secret".encode("utf-16-le") + b"\x00\x00"
        self.assertEqual([t for _, t in extract(data, wide=True)], ["secret"])

    def test_no_strings(self):
        self.assertEqual(list(extract(b"\x00\x01\x02")), [])


if __name__ == "__main__":
    unittest.main()
