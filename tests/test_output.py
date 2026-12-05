import argparse
import contextlib
import io
import json
import unittest

from ctfkit import output


def ns(**kwargs):
    return argparse.Namespace(**kwargs)


class ReadTextArgTests(unittest.TestCase):
    def test_plain_value(self):
        self.assertEqual(output.read_text_arg(ns(text="hello")), "hello")

    def test_dash_reads_stdin(self):
        with patch_stdin("from pipe\n"):
            self.assertEqual(output.read_text_arg(ns(text="-")), "from pipe\n")

    def test_missing_reads_stdin(self):
        with patch_stdin("from pipe\n"):
            self.assertEqual(output.read_text_arg(ns(text=None)), "from pipe\n")


class DumpTests(unittest.TestCase):
    def render(self, data):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            output.dump(data)
        return buf.getvalue()

    def test_round_trip(self):
        data = {"b": 2, "a": [1, 2], "c": {"x": True}}
        self.assertEqual(json.loads(self.render(data)), data)

    def test_sorted_keys(self):
        self.assertLess(self.render({"b": 1, "a": 2}).index('"a"'),
                        self.render({"b": 1, "a": 2}).index('"b"'))

    def test_bytes_become_hex(self):
        self.assertEqual(json.loads(self.render({"raw": b"\xde\xad"})), {"raw": "dead"})

    def test_unserialisable_raises(self):
        with self.assertRaises(TypeError):
            self.render({"x": object()})


class patch_stdin(contextlib.AbstractContextManager):
    def __init__(self, text):
        import sys
        self._sys = sys
        self._old = sys.stdin
        self._text = text

    def __enter__(self):
        self._sys.stdin = io.StringIO(self._text)

    def __exit__(self, *exc):
        self._sys.stdin = self._old


if __name__ == "__main__":
    unittest.main()
