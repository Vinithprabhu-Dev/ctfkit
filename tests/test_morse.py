import unittest

from ctfkit import morse


class MorseTests(unittest.TestCase):
    def test_sos(self):
        self.assertEqual(morse.encode("SOS"), "... --- ...")

    def test_words_use_slash(self):
        self.assertEqual(morse.encode("hi all"), ".... .. / .- .-.. .-..")

    def test_decode_slash_words(self):
        self.assertEqual(morse.decode(".... .. / .- .-.. .-.."), "hi all")

    def test_decode_triple_space_words(self):
        self.assertEqual(morse.decode(".... ..   .-"), "hi a")

    def test_roundtrip_with_digits_and_punctuation(self):
        text = "flag 42, ok?"
        self.assertEqual(morse.decode(morse.encode(text)), text)

    def test_unknown_character(self):
        with self.assertRaises(ValueError):
            morse.encode("a~b")

    def test_unknown_symbol(self):
        with self.assertRaises(ValueError):
            morse.decode("......-......")


if __name__ == "__main__":
    unittest.main()
