import unittest

from ctfkit.scoring import score_text


class ScoreTextTests(unittest.TestCase):
    def test_english_beats_gibberish(self):
        self.assertGreater(score_text("the quick brown fox jumps"), score_text("xqzjvkwpzz qxj"))

    def test_binary_scores_low(self):
        self.assertLess(score_text(bytes(range(0, 30))), 0)

    def test_empty_is_zero(self):
        self.assertEqual(score_text(b""), 0.0)

    def test_accepts_str_and_bytes(self):
        self.assertEqual(score_text("hello world"), score_text(b"hello world"))


if __name__ == "__main__":
    unittest.main()
