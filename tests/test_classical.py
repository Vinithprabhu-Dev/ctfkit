import unittest

from ctfkit import classical


class CaesarTests(unittest.TestCase):
    def test_known_value(self):
        self.assertEqual(classical.caesar("Hello, World!", 3), "Khoor, Zruog!")

    def test_negative_shift_reverses(self):
        self.assertEqual(classical.caesar("Khoor", -3), "Hello")

    def test_wraps_around(self):
        self.assertEqual(classical.caesar("xyz", 3), "abc")

    def test_bruteforce_ranks_plaintext_first(self):
        secret = classical.caesar("meet me at the old bridge at midnight", 11)
        best = classical.caesar_bruteforce(secret)[0]
        self.assertEqual(best[0], 11)
        self.assertEqual(best[1], "meet me at the old bridge at midnight")


class AtbashTests(unittest.TestCase):
    def test_known_value(self):
        self.assertEqual(classical.atbash("Hello"), "Svool")

    def test_self_inverse(self):
        self.assertEqual(classical.atbash(classical.atbash("Flag{abc}")), "Flag{abc}")


class VigenereTests(unittest.TestCase):
    def test_wikipedia_example(self):
        self.assertEqual(classical.vigenere("ATTACKATDAWN", "LEMON"), "LXFOPVEFRNHR")

    def test_decrypt(self):
        self.assertEqual(classical.vigenere("LXFOPVEFRNHR", "LEMON", decrypt=True), "ATTACKATDAWN")

    def test_key_skips_non_letters(self):
        enc = classical.vigenere("attack at dawn", "lemon")
        self.assertEqual(classical.vigenere(enc, "lemon", decrypt=True), "attack at dawn")

    def test_empty_key_rejected(self):
        with self.assertRaises(ValueError):
            classical.vigenere("abc", "123")


class AffineTests(unittest.TestCase):
    def test_known_value(self):
        self.assertEqual(classical.affine("AFFINECIPHER", 5, 8), "IHHWVCSWFRCP")

    def test_decrypt(self):
        self.assertEqual(classical.affine("IHHWVCSWFRCP", 5, 8, decrypt=True), "AFFINECIPHER")

    def test_keeps_case_and_punctuation(self):
        enc = classical.affine("Hello, World!", 7, 3)
        self.assertEqual(classical.affine(enc, 7, 3, decrypt=True), "Hello, World!")

    def test_a_must_be_coprime(self):
        with self.assertRaises(ValueError):
            classical.affine("abc", 2, 1)

    def test_bruteforce_recovers_key(self):
        plain = "the answer is hidden in plain sight so look again"
        a, b, text, _ = classical.affine_bruteforce(classical.affine(plain, 11, 4))[0]
        self.assertEqual((a, b, text), (11, 4, plain))


if __name__ == "__main__":
    unittest.main()
