import unittest

from ctfkit import classical, freq


class FreqTests(unittest.TestCase):
    def test_counts_ignore_case_and_symbols(self):
        counts = freq.letter_counts("Aa, b!1")
        self.assertEqual(counts["a"], 2)
        self.assertEqual(counts["b"], 1)
        self.assertEqual(sum(counts.values()), 3)

    def test_ioc_short_input(self):
        self.assertEqual(freq.index_of_coincidence("a"), 0.0)

    def test_ioc_single_letter_is_one(self):
        self.assertEqual(freq.index_of_coincidence("aaaa"), 1.0)

    def test_english_ioc_is_near_expected(self):
        text = ("it was the best of times it was the worst of times it was the age of "
                "wisdom it was the age of foolishness it was the epoch of belief")
        self.assertGreater(freq.index_of_coincidence(text), 0.055)

    def test_caesar_keeps_ioc(self):
        text = "attack the northern gate before the sun rises over the hills"
        self.assertAlmostEqual(
            freq.index_of_coincidence(text),
            freq.index_of_coincidence(classical.caesar(text, 7)),
        )


if __name__ == "__main__":
    unittest.main()
