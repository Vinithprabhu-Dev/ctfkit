import unittest

from ctfkit import convert


class ConvertTests(unittest.TestCase):
    def test_parse_with_prefixes_and_separators(self):
        self.assertEqual(convert.parse_number("0xff", "hex"), 255)
        self.assertEqual(convert.parse_number("0b1010_1010", "bin"), 170)
        self.assertEqual(convert.parse_number("1 0 0", "dec"), 100)
        self.assertEqual(convert.parse_number("0o17", "oct"), 15)

    def test_invalid_digit(self):
        with self.assertRaises(ValueError):
            convert.parse_number("12", "bin")

    def test_empty(self):
        with self.assertRaises(ValueError):
            convert.parse_number("0x", "hex")

    def test_format(self):
        self.assertEqual(convert.format_number(255, "hex"), "0xff")
        self.assertEqual(convert.format_number(5, "bin"), "0b101")
        self.assertEqual(convert.format_number(8, "oct"), "0o10")
        self.assertEqual(convert.format_number(8, "dec"), "8")

    def test_text_roundtrip(self):
        self.assertEqual(convert.number_to_text(convert.text_to_number("flag{ok}")), "flag{ok}")

    def test_number_to_text_known(self):
        self.assertEqual(convert.number_to_text(0x6869), "hi")

    def test_negative_to_text(self):
        with self.assertRaises(ValueError):
            convert.number_to_text(-1)

    def test_all_forms_includes_text(self):
        forms = convert.all_forms(0x4142)
        self.assertEqual(forms["text"], "AB")
        self.assertEqual(forms["dec"], "16706")

    def test_zero_has_no_text_form(self):
        self.assertNotIn("text", convert.all_forms(0))


if __name__ == "__main__":
    unittest.main()
