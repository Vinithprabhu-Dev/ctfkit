import struct
import unittest

from ctfkit import appended
from tests.pngfixtures import make_png

PNG = make_png(1, 1, [b"\x00\x00\x00"])


def make_zip(comment=b""):
    eocd = b"PK\x05\x06" + b"\x00" * 16 + struct.pack("<H", len(comment)) + comment
    return b"PK\x03\x04" + b"\x00" * 26 + eocd


class AppendedTests(unittest.TestCase):
    def test_clean_png(self):
        self.assertIsNone(appended.find_appended(PNG))

    def test_png_with_trailing_data(self):
        fmt, end, trailing = appended.find_appended(PNG + b"flag{hidden}")
        self.assertEqual((fmt, end, trailing), ("PNG", len(PNG), b"flag{hidden}"))

    def test_trailing_newline_is_ignored(self):
        self.assertIsNone(appended.find_appended(PNG + b"\n"))

    def test_jpeg(self):
        jpeg = b"\xff\xd8\xff\xe0" + b"\x00" * 10 + b"\xff\xd9"
        self.assertIsNone(appended.find_appended(jpeg))
        self.assertEqual(appended.find_appended(jpeg + b"secret")[2], b"secret")

    def test_zip_comment_is_not_appended_data(self):
        self.assertIsNone(appended.find_appended(make_zip(b"a comment")))

    def test_zip_with_trailing_data(self):
        self.assertEqual(appended.find_appended(make_zip() + b"tail")[2], b"tail")

    def test_pdf(self):
        pdf = b"%PDF-1.4\n1 0 obj\n%%EOF\n"
        self.assertIsNone(appended.find_appended(pdf))
        self.assertEqual(appended.find_appended(pdf + b"payload")[2].strip(), b"payload")

    def test_unknown_format(self):
        self.assertIsNone(appended.end_of_file_offset(b"plain text"))

    def test_carve_finds_embedded_zip(self):
        hits = appended.carve_signatures(PNG + make_zip())
        self.assertIn((len(PNG), "ZIP archive (also docx, xlsx, jar, apk)"), hits)

    def test_carve_skips_the_file_itself(self):
        self.assertEqual(appended.carve_signatures(PNG), [])


if __name__ == "__main__":
    unittest.main()
