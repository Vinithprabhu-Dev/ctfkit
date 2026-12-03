import unittest

from ctfkit import transposition as t


class RailFenceTests(unittest.TestCase):
    def test_classic_example(self):
        self.assertEqual(t.railfence_encrypt("WEAREDISCOVEREDFLEEATONCE", 3), "WECRLTEERDSOEEFEAOCAIVDEN")

    def test_decrypt_classic_example(self):
        self.assertEqual(t.railfence_decrypt("WECRLTEERDSOEEFEAOCAIVDEN", 3), "WEAREDISCOVEREDFLEEATONCE")

    def test_roundtrip_many_rail_counts(self):
        text = "the flag is hidden in the zigzag"
        for rails in range(2, 8):
            self.assertEqual(t.railfence_decrypt(t.railfence_encrypt(text, rails), rails), text)

    def test_too_few_rails(self):
        with self.assertRaises(ValueError):
            t.railfence_encrypt("abc", 1)

    def test_bruteforce_finds_rails(self):
        plain = "meet me by the old stone bridge at midnight tonight"
        best = t.railfence_bruteforce(t.railfence_encrypt(plain, 4))[0]
        self.assertEqual(best[0], 4)
        self.assertEqual(best[1], plain)


class ColumnarTests(unittest.TestCase):
    def test_known_value(self):
        self.assertEqual(t.columnar_encrypt("abcdef", "21"), "bdface")

    def test_roundtrip(self):
        enc = t.columnar_encrypt("attackatdawnbehindthewall", "hack")
        self.assertTrue(t.columnar_decrypt(enc, "hack").startswith("attackatdawnbehindthewall"))

    def test_repeated_key_letters_keep_left_to_right_order(self):
        enc = t.columnar_encrypt("abcdef", "aab")
        self.assertEqual(t.columnar_decrypt(enc, "aab"), "abcdef")

    def test_bad_length(self):
        with self.assertRaises(ValueError):
            t.columnar_decrypt("abcde", "abc")

    def test_empty_key(self):
        with self.assertRaises(ValueError):
            t.columnar_encrypt("abc", "")


if __name__ == "__main__":
    unittest.main()
