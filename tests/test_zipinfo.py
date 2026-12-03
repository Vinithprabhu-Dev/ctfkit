import io
import unittest
import zipfile

from ctfkit import zipinfo


def make_zip(files, comment=b""):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
        archive.comment = comment
    return buffer.getvalue()


class ZipInfoTests(unittest.TestCase):
    def test_clean_archive(self):
        self.assertEqual(zipinfo.inspect(make_zip({"a.txt": b"hello"})), [])

    def test_archive_comment(self):
        findings = zipinfo.inspect(make_zip({"a.txt": b"x"}, comment=b"secret note"))
        self.assertEqual(findings, ["archive comment: b'secret note'"])

    def test_trailing_data(self):
        findings = zipinfo.inspect(make_zip({"a.txt": b"x"}) + b"hidden bytes")
        self.assertTrue(any("12 bytes after the end" in f for f in findings))

    def test_prepended_data(self):
        findings = zipinfo.inspect(b"JUNK" + make_zip({"a.txt": b"x"}))
        self.assertTrue(any("does not start at offset 0" in f for f in findings))

    def test_path_traversal_name(self):
        findings = zipinfo.inspect(make_zip({"../evil.sh": b"x"}))
        self.assertTrue(any("path traversal" in f for f in findings))

    def test_file_comment_and_extra(self):
        info = zipfile.ZipInfo("a.txt")
        info.comment = b"per-file note"
        info.extra = b"\xaa\xbb\x02\x00hi"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(info, b"x")
        findings = zipinfo.inspect(buffer.getvalue())
        self.assertTrue(any("file comment" in f for f in findings))
        self.assertTrue(any("extra field" in f for f in findings))

    def test_encrypted_flag(self):
        data = bytearray(make_zip({"a.txt": b"x"}))
        central = data.rfind(b"PK\x01\x02")
        data[central + 8] |= 1  # general purpose bit flag
        self.assertTrue(any("encrypted" in f for f in zipinfo.inspect(bytes(data))))

    def test_header_name_mismatch(self):
        data = bytearray(make_zip({"aaaa.txt": b"x"}))
        data[30:34] = b"bbbb"  # local header file name
        self.assertTrue(any("disagree" in f for f in zipinfo.inspect(bytes(data))))

    def test_not_a_zip(self):
        with self.assertRaises(ValueError):
            zipinfo.inspect(b"hello")


if __name__ == "__main__":
    unittest.main()
