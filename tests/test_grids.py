import unittest

from ctfkit import grids


class GridTests(unittest.TestCase):
    def test_square_from_key(self):
        self.assertEqual(grids.make_square("monarchy"), "MONARCHYBDEFGIKLPQSTUVWXZ")

    def test_j_folds_into_i(self):
        self.assertEqual(grids.make_square("jazz")[:3], "IAZ")

    def test_playfair_classic_example(self):
        # Well known textbook example with key MONARCHY.
        self.assertEqual(grids.playfair_encrypt("instruments", "monarchy"), "GATLMZCLRQXA")

    def test_playfair_roundtrip_with_padding(self):
        cipher = grids.playfair_encrypt("balloon", "secret")
        plain = grids.playfair_decrypt(cipher, "secret")
        self.assertEqual(plain, "BALXLOON")

    def test_playfair_odd_ciphertext(self):
        with self.assertRaises(ValueError):
            grids.playfair_decrypt("ABC", "key")

    def test_playfair_double_pair_rejected(self):
        with self.assertRaises(ValueError):
            grids.playfair_decrypt("AABC", "key")

    def test_pad_letter_x_doubles_use_q(self):
        self.assertEqual(grids._pairs("xx"), [("X", "Q"), ("X", "Q")])

    def test_polybius_known(self):
        self.assertEqual(grids.polybius_encrypt("hello"), "23 15 31 31 34")
        self.assertEqual(grids.polybius_decrypt("23 15 31 31 34"), "HELLO")

    def test_polybius_with_key(self):
        cipher = grids.polybius_encrypt("attack", "zebra")
        self.assertEqual(grids.polybius_decrypt(cipher, "zebra"), "ATTACK")

    def test_polybius_bad_digits(self):
        with self.assertRaises(ValueError):
            grids.polybius_decrypt("96")
        with self.assertRaises(ValueError):
            grids.polybius_decrypt("123")


if __name__ == "__main__":
    unittest.main()
