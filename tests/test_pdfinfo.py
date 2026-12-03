import unittest

from ctfkit import pdfinfo

BASE = (b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        b"trailer\n<< /Root 1 0 R >>\n%%EOF\n")


class PdfInfoTests(unittest.TestCase):
    def test_clean_pdf(self):
        report = pdfinfo.inspect(BASE)
        self.assertEqual(report["version"], "1.4")
        self.assertEqual(report["objects"], 2)
        self.assertEqual(pdfinfo.findings(report), [])

    def test_not_a_pdf(self):
        with self.assertRaises(ValueError):
            pdfinfo.inspect(b"hello")

    def test_javascript_and_openaction(self):
        data = BASE.replace(b"/Catalog", b"/Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >>")
        report = pdfinfo.inspect(data)
        self.assertIn("/JavaScript", report["markers"])
        self.assertIn("/OpenAction", report["markers"])
        self.assertIn("/JS", report["markers"])

    def test_obfuscated_name_is_decoded(self):
        data = BASE.replace(b"/Catalog", b"/Catalog /#4aavaScript")
        self.assertIn("/JavaScript", pdfinfo.inspect(data)["markers"])

    def test_js_does_not_match_javascript_prefix(self):
        data = BASE.replace(b"/Catalog", b"/Catalog /JavaScript")
        self.assertNotIn("/JS", pdfinfo.inspect(data)["markers"])

    def test_incremental_update_and_trailing(self):
        data = BASE + b"3 0 obj\n<< >>\nendobj\n%%EOF\nsecret"
        report = pdfinfo.inspect(data)
        self.assertEqual(report["eof_markers"], 2)
        self.assertEqual(report["trailing_bytes"], 6)
        self.assertEqual(len(pdfinfo.findings(report)), 2)

    def test_info_fields(self):
        data = BASE + b"<< /Title (My doc) /Author (a\\)b) >>"
        info = pdfinfo.inspect(data)["info"]
        self.assertEqual(info["Title"], "My doc")
        self.assertEqual(info["Author"], "a\\)b")

    def test_encrypted(self):
        data = BASE.replace(b"/Root 1 0 R", b"/Root 1 0 R /Encrypt 9 0 R")
        self.assertTrue(pdfinfo.inspect(data)["encrypted"])


if __name__ == "__main__":
    unittest.main()
