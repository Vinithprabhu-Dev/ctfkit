import base64
import contextlib
import io
import json
import os
import tempfile
import unittest

from ctfkit.cli import main


def run_json(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(argv))
    return code, json.loads(out.getvalue())


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


class JsonOutputTests(unittest.TestCase):
    def test_hashid(self):
        _, data = run_json("hashid", "--json", "5d41402abc4b2a76b9719d911017c592")
        self.assertEqual(data["5d41402abc4b2a76b9719d911017c592"][0], "MD5")

    def test_jwt(self):
        token = "%s.%s.c2ln" % (b64({"alg": "none"}), b64({"sub": "1"}))
        _, data = run_json("jwt", "--json", token)
        self.assertEqual(data["payload"], {"sub": "1"})
        self.assertTrue(any("unsigned" in w for w in data["warnings"]))

    def test_entropy_with_blocks(self):
        _, data = run_json("entropy", "--json", "--blocks", "--block-size", "4", "aaaabcde")
        self.assertEqual(data["bytes"], 8)
        self.assertEqual([b["offset"] for b in data["blocks"]], [0, 4])

    def test_filetype(self):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"\x7fELF" + b"\x00" * 16)
        self.addCleanup(os.unlink, handle.name)
        _, data = run_json("filetype", "--json", handle.name)
        self.assertEqual(data[handle.name], ["ELF executable"])


if __name__ == "__main__":
    unittest.main()
