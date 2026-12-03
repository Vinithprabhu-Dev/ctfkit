import unittest

from ctfkit import encoding


class EncodingTests(unittest.TestCase):
    def test_roundtrip_every_scheme(self):
        for scheme in encoding.SCHEMES:
            with self.subTest(scheme=scheme):
                coded = encoding.encode(scheme, b"flag{hello world}")
                self.assertEqual(encoding.decode(scheme, coded), b"flag{hello world}")

    def test_base64_known_value(self):
        self.assertEqual(encoding.encode("base64", b"hello"), "aGVsbG8=")

    def test_base58_known_value(self):
        self.assertEqual(encoding.encode("base58", b"hello world"), "StV1DL6CwTryKyV")

    def test_base58_keeps_leading_zero_bytes(self):
        coded = encoding.encode("base58", b"\x00\x00ab")
        self.assertTrue(coded.startswith("11"))
        self.assertEqual(encoding.decode("base58", coded), b"\x00\x00ab")

    def test_base58_rejects_ambiguous_characters(self):
        with self.assertRaises(ValueError):
            encoding.decode("base58", "0OIl")

    def test_base85_known_value(self):
        self.assertEqual(encoding.encode("base85", b"hello"), "Xk~0{Zv")

    def test_base64_missing_padding(self):
        self.assertEqual(encoding.decode("base64", "aGVsbG8"), b"hello")

    def test_hex_with_prefix_and_spaces(self):
        self.assertEqual(encoding.decode("hex", "0x68 65 6c 6c 6f"), b"hello")

    def test_binary_requires_full_bytes(self):
        with self.assertRaises(ValueError):
            encoding.decode("binary", "0101")

    def test_url_decoding(self):
        self.assertEqual(encoding.decode("url", "a%20b%2Fc"), b"a b/c")

    def test_auto_finds_base64(self):
        schemes = [s for s, _ in encoding.decode_auto("ZmxhZ3tleGFtcGxlfQ==")]
        self.assertIn("base64", schemes)

    def test_auto_skips_unprintable(self):
        self.assertNotIn("hex", [s for s, _ in encoding.decode_auto("ff00fe01")])

    def test_auto_ignores_rot13_noise(self):
        schemes = [s for s, _ in encoding.decode_auto("ZmxhZ3tleGFtcGxlfQ==")]
        self.assertNotIn("rot13", schemes)

    def test_auto_keeps_real_rot13(self):
        found = dict(encoding.decode_auto("Uryyb jbeyq, guvf vf frperg"))
        self.assertEqual(found["rot13"], b"Hello world, this is secret")


if __name__ == "__main__":
    unittest.main()
