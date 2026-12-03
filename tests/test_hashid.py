import hashlib
import unittest

from ctfkit.hashid import identify


class HashIdTests(unittest.TestCase):
    def test_md5(self):
        self.assertEqual(identify(hashlib.md5(b"a").hexdigest())[0], "MD5")

    def test_sha1(self):
        self.assertEqual(identify(hashlib.sha1(b"a").hexdigest())[0], "SHA-1")

    def test_sha256(self):
        self.assertEqual(identify(hashlib.sha256(b"a").hexdigest())[0], "SHA-256")

    def test_sha512(self):
        self.assertEqual(identify(hashlib.sha512(b"a").hexdigest())[0], "SHA-512")

    def test_bcrypt(self):
        h = "$2b$12$" + "a" * 53
        self.assertEqual(identify(h), ["bcrypt"])

    def test_sha512crypt(self):
        h = "$6$saltsalt$" + "A" * 86
        self.assertEqual(identify(h), ["sha512crypt"])

    def test_mysql(self):
        self.assertEqual(identify("*" + "A" * 40), ["MySQL 4.1+ (sha1 of sha1)"])

    def test_unknown(self):
        self.assertEqual(identify("not a hash"), [])

    def test_whitespace_is_ignored(self):
        self.assertEqual(identify("  " + hashlib.md5(b"a").hexdigest() + "\n")[0], "MD5")


if __name__ == "__main__":
    unittest.main()
