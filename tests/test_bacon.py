import unittest

from ctfkit import bacon


class BaconTests(unittest.TestCase):
    def test_known_letters(self):
        self.assertEqual(bacon.encode("abz"), "aaaaa aaaab bbaab")

    def test_decode(self):
        self.assertEqual(bacon.decode("aaaaa aaaab bbaab"), "abz")

    def test_decode_binary_digits_and_case(self):
        self.assertEqual(bacon.decode("00000 00001 11001"), "abz")
        self.assertEqual(bacon.decode("AAAAA AAAAB"), "ab")

    def test_roundtrip_drops_non_letters(self):
        self.assertEqual(bacon.decode(bacon.encode("Hello, World 1")), "helloworld")

    def test_bad_length(self):
        with self.assertRaises(ValueError):
            bacon.decode("aaaa")

    def test_group_out_of_alphabet(self):
        with self.assertRaises(ValueError):
            bacon.decode("bbbbb")


if __name__ == "__main__":
    unittest.main()
