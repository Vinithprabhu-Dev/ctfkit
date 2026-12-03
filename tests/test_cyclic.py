import unittest

from ctfkit import cyclic


class CyclicTests(unittest.TestCase):
    def test_sequence_length(self):
        self.assertEqual(len(cyclic.de_bruijn("ab", 3)), 8)
        self.assertEqual(len(cyclic.de_bruijn(cyclic.ALPHABET, 4)), 26 ** 4)

    def test_every_ngram_unique(self):
        seq = cyclic.pattern(20000)
        grams = [seq[i:i + 4] for i in range(len(seq) - 3)]
        self.assertEqual(len(grams), len(set(grams)))

    def test_pattern_prefix(self):
        self.assertEqual(cyclic.pattern(8), "aaaabaaa")

    def test_find_offset_of_substring(self):
        seq = cyclic.pattern(5000)
        self.assertEqual(cyclic.find_offset(seq[1234:1238]), 1234)

    def test_find_offset_of_register_value(self):
        seq = cyclic.pattern(5000)
        value = int.from_bytes(seq[777:781].encode(), "little")
        self.assertEqual(cyclic.find_offset(value), 777)

    def test_not_found(self):
        self.assertIsNone(cyclic.find_offset("AAAA"))

    def test_too_short_to_search(self):
        with self.assertRaises(ValueError):
            cyclic.find_offset("ab")

    def test_pattern_too_long(self):
        with self.assertRaises(ValueError):
            cyclic.pattern(100, n=2, alphabet="ab")

    def test_eight_byte_pattern(self):
        seq = cyclic.pattern(3000, n=8)
        self.assertEqual(cyclic.find_offset(seq[1000:1008], n=8), 1000)


if __name__ == "__main__":
    unittest.main()
