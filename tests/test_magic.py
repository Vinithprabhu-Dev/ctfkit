import unittest

from ctfkit.magic import identify


class MagicTests(unittest.TestCase):
    def test_png(self):
        self.assertEqual(identify(b"\x89PNG\r\n\x1a\n" + b"\x00" * 20), ["PNG image"])

    def test_elf(self):
        self.assertEqual(identify(b"\x7fELF\x02\x01"), ["ELF executable"])

    def test_pdf(self):
        self.assertEqual(identify(b"%PDF-1.7\n"), ["PDF document"])

    def test_mp4_has_offset_signature(self):
        self.assertEqual(identify(b"\x00\x00\x00\x18ftypmp42"), ["ISO media (MP4, MOV, HEIC)"])

    def test_tar_offset_signature(self):
        data = b"\x00" * 257 + b"ustar" + b"\x00" * 10
        self.assertEqual(identify(data), ["tar archive"])

    def test_unknown(self):
        self.assertEqual(identify(b"plain text"), [])

    def test_short_input(self):
        self.assertEqual(identify(b""), [])


if __name__ == "__main__":
    unittest.main()
