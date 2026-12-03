import hashlib
import os
import tempfile
import unittest

from ctfkit import hashing


class HashingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _write(self, name, data):
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_hash_bytes_matches_hashlib(self):
        self.assertEqual(hashing.hash_bytes("sha256", b"abc"), hashlib.sha256(b"abc").hexdigest())

    def test_hash_file(self):
        path = self._write("f.bin", b"x" * 200000)
        self.assertEqual(hashing.hash_file("md5", path), hashlib.md5(b"x" * 200000).hexdigest())

    def test_crack_auto_detects_md5(self):
        words = self._write("words.txt", b"admin\r\nletmein\nhunter2\n")
        target = hashlib.md5(b"hunter2").hexdigest()
        self.assertEqual(hashing.crack(target, words), ("hunter2", "md5"))

    def test_crack_sha1_uppercase_hash(self):
        words = self._write("words.txt", b"alpha\nbeta\n")
        target = hashlib.sha1(b"beta").hexdigest().upper()
        self.assertEqual(hashing.crack(target, words), ("beta", "sha1"))

    def test_crack_miss(self):
        words = self._write("words.txt", b"alpha\n")
        self.assertIsNone(hashing.crack(hashlib.md5(b"zzz").hexdigest(), words))

    def test_crack_unknown_format_needs_algorithm(self):
        words = self._write("words.txt", b"alpha\n")
        with self.assertRaises(ValueError):
            hashing.crack("nothex", words)


if __name__ == "__main__":
    unittest.main()
