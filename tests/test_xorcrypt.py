import unittest

from ctfkit import xorcrypt

PLAIN = (
    b"Burning 'em, if you ain't quick and nimble I go crazy when I hear a "
    b"cymbal and the rhythm of the night keeps pushing through the dark "
    b"streets while the city sleeps and nobody notices the quiet signal"
)


class XorTests(unittest.TestCase):
    def test_xor_is_symmetric(self):
        enc = xorcrypt.xor_bytes(b"secret", b"key")
        self.assertEqual(xorcrypt.xor_bytes(enc, b"key"), b"secret")

    def test_empty_key_rejected(self):
        with self.assertRaises(ValueError):
            xorcrypt.xor_bytes(b"abc", b"")

    def test_hamming_known_value(self):
        self.assertEqual(xorcrypt.hamming(b"this is a test", b"wokka wokka!!!"), 37)

    def test_hamming_length_mismatch(self):
        with self.assertRaises(ValueError):
            xorcrypt.hamming(b"a", b"ab")

    def test_single_byte_crack(self):
        enc = bytes(b ^ 0x58 for b in PLAIN)
        key, plain, _ = xorcrypt.crack_single_byte(enc)[0]
        self.assertEqual(key, 0x58)
        self.assertEqual(plain, PLAIN)

    def test_repeating_key_crack(self):
        enc = xorcrypt.xor_bytes(PLAIN, b"ICE")
        key, plain = xorcrypt.crack_repeating_key(enc)
        self.assertEqual(plain, PLAIN)
        self.assertEqual(key, b"ICE")

    def test_too_short_to_crack(self):
        with self.assertRaises(ValueError):
            xorcrypt.crack_repeating_key(b"abc")


if __name__ == "__main__":
    unittest.main()
