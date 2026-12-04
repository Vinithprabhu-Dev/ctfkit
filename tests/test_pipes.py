import contextlib
import io
import unittest
from unittest import mock

from ctfkit.cli import main


def run_with_stdin(stdin_text, *argv):
    out = io.StringIO()
    with mock.patch("sys.stdin", io.StringIO(stdin_text)):
        with contextlib.redirect_stdout(out):
            code = main(list(argv))
    return code, out.getvalue()


class PipeInputTests(unittest.TestCase):
    def test_decode_reads_stdin(self):
        code, out = run_with_stdin("aGk=", "decode", "base64")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "hi")

    def test_encode_reads_stdin(self):
        _, out = run_with_stdin("hi", "encode", "base64")
        self.assertEqual(out.strip(), "aGk=")

    def test_dash_means_stdin(self):
        _, out = run_with_stdin("aGk=", "decode", "base64", "-")
        self.assertEqual(out.strip(), "hi")

    def test_caesar_reads_stdin(self):
        _, out = run_with_stdin("khoor", "caesar", "-d")
        self.assertEqual(out.strip(), "hello")

    def test_bacon_reads_stdin(self):
        _, out = run_with_stdin("abc", "bacon")
        self.assertEqual(out.strip(), "aaaaa aaaab aaaba")

    def test_morse_reads_stdin(self):
        _, out = run_with_stdin("sos", "morse")
        self.assertEqual(out.strip(), "... --- ...")

    def test_unwrap_reads_stdin(self):
        _, out = run_with_stdin("YUdrPQ==", "unwrap")
        self.assertIn("layers: base64 -> base64", out)

    def test_railfence_reads_stdin(self):
        _, out = run_with_stdin("hello", "railfence")
        self.assertEqual(out.strip(), "hoell")

    def test_vigenere_reads_stdin(self):
        _, out = run_with_stdin("hello", "vigenere", "key")
        self.assertEqual(out.strip(), "rijvs")

    def test_chain_decode_auto_pipe(self):
        # the roadmap case: pipe one command's output into another
        _, encoded = run_with_stdin("hello", "encode", "base64")
        _, decoded = run_with_stdin(encoded, "decode", "auto")
        self.assertIn("hello", decoded)


if __name__ == "__main__":
    unittest.main()
