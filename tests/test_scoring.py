import unittest

from ctfkit.scoring import bigram_score, score_text


class ScoreTextTests(unittest.TestCase):
    def test_english_beats_gibberish(self):
        self.assertGreater(score_text("the quick brown fox jumps"), score_text("xqzjvkwpzz qxj"))

    def test_binary_scores_low(self):
        self.assertLess(score_text(bytes(range(0, 30))), 0)

    def test_empty_is_zero(self):
        self.assertEqual(score_text(b""), 0.0)

    def test_accepts_str_and_bytes(self):
        self.assertEqual(score_text("hello world"), score_text(b"hello world"))


class BigramScoreTests(unittest.TestCase):
    def test_english_beats_shuffled_letters(self):
        self.assertGreater(bigram_score("the other thing is in there"), bigram_score("hte ohter tihng si ni htere"))

    def test_short_input(self):
        self.assertEqual(bigram_score("a"), 0.0)

    def test_range(self):
        self.assertTrue(0.0 <= bigram_score("hello world") <= 1.0)


if __name__ == "__main__":
    unittest.main()
