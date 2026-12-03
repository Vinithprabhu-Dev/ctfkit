import unittest

from ctfkit import passcheck


class PasscheckTests(unittest.TestCase):
    def test_charset_sizes(self):
        self.assertEqual(passcheck.charset_size("abc"), 26)
        self.assertEqual(passcheck.charset_size("aB1"), 62)
        self.assertEqual(passcheck.charset_size(""), 0)

    def test_entropy_grows_with_length(self):
        self.assertGreater(passcheck.entropy_bits("abcdefghij"), passcheck.entropy_bits("abcde"))

    def test_common_password_is_very_weak(self):
        self.assertEqual(passcheck.rating("Password"), "very weak")
        self.assertIn("most common", passcheck.problems("password")[0])

    def test_keyboard_run_detected(self):
        self.assertTrue(any("keyboard run" in p for p in passcheck.problems("xqwertyx9")))

    def test_repeats_detected(self):
        self.assertTrue(any("repeats" in p for p in passcheck.problems("aaaaaaaaaaaaa")))

    def test_long_mixed_password_is_strong(self):
        self.assertIn(passcheck.rating("c0rrect-Horse-battery-Staple!"), ("strong", "very strong"))

    def test_short_is_flagged(self):
        self.assertIn("is shorter than 12 characters", passcheck.problems("Tr0ub&3"))


if __name__ == "__main__":
    unittest.main()
