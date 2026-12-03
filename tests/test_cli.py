import contextlib
import io
import unittest

from ctfkit.cli import main


def run(*argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_no_command_prints_help(self):
        code, out, _ = run()
        self.assertEqual(code, 0)
        self.assertIn("usage: ctfkit", out)

    def test_encode_hex(self):
        self.assertEqual(run("encode", "hex", "hi")[1], "6869\n")

    def test_decode_auto_miss_returns_one(self):
        self.assertEqual(run("decode", "auto", "\x01\x02")[0], 1)

    def test_caesar_brute_top_result(self):
        code, out, _ = run("caesar", "-b", "--top", "1", "Khoor Zruog, wklv lv d whvw")
        self.assertEqual(code, 0)
        self.assertIn("Hello World, this is a test", out)

    def test_hashid(self):
        self.assertIn("MD5", run("hashid", "5d41402abc4b2a76b9719d911017c592")[1])

    def test_bad_input_returns_error_code(self):
        code, _, err = run("decode", "hex", "zz")
        self.assertEqual(code, 2)
        self.assertIn("ctfkit: error", err)

    def test_every_tool_module_registers(self):
        import importlib
        from ctfkit.cli import TOOL_MODULES, build_parser
        for name in TOOL_MODULES:
            self.assertTrue(hasattr(importlib.import_module("ctfkit." + name), "register"), name)
        build_parser()


if __name__ == "__main__":
    unittest.main()
