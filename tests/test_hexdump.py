import unittest

from ctfkit.hexdump import dump


class HexdumpTests(unittest.TestCase):
    def test_full_line(self):
        line = next(dump(b"ABCDEFGHIJKLMNOP"))
        self.assertTrue(line.startswith("00000000  41 42 43 44 45 46 47 48  49 4a"))
        self.assertTrue(line.endswith("|ABCDEFGHIJKLMNOP|"))

    def test_nonprintable_becomes_dot(self):
        self.assertTrue(next(dump(b"a\x00b")).endswith("|a.b|"))

    def test_second_line_offset(self):
        lines = list(dump(bytes(range(20))))
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[1].startswith("00000010"))

    def test_start_offset(self):
        self.assertTrue(next(dump(b"abc", start=0x100)).startswith("00000100"))

    def test_empty(self):
        self.assertEqual(list(dump(b"")), [])


if __name__ == "__main__":
    unittest.main()
