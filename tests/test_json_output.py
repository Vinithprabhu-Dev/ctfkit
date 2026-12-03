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
    def test_convert(self):
        _, data = run_json("convert", "--json", "255")
        self.assertEqual(data["hex"], "0xff")

    def test_zipinfo(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.zip")
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("a.txt", "x")
                archive.comment = b"note"
            _, data = run_json("zipinfo", "--json", path)
        self.assertEqual(data["findings"], ["archive comment: b'note'"])

    def test_headeraudit(self):
        from unittest import mock
        with mock.patch("ctfkit.headeraudit.fetch_headers", return_value=(200, {}, "https://example.test/")):
            code, data = run_json("headeraudit", "--json", "https://example.test/")
        self.assertEqual(code, 1)
        self.assertTrue(data["failed"])
        self.assertEqual(data["status"], 200)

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


class MoreJsonTests(unittest.TestCase):
    def test_passcheck(self):
        _, data = run_json("passcheck", "--json", "password")
        self.assertEqual(data["rating"], "very weak")
        self.assertEqual(data["length"], 8)

    def test_portscan_local_listener(self):
        import socket
        server = socket.socket()
        self.addCleanup(server.close)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        _, data = run_json("portscan", "--json", "127.0.0.1", "-p", str(port), "-t", "0.5")
        self.assertEqual([e["port"] for e in data["open"]], [port])

    def test_appended(self):
        from tests.pngfixtures import make_png
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(make_png(1, 1, [b"\x00\x00\x00"]) + b"extra")
        self.addCleanup(os.unlink, handle.name)
        _, data = run_json("appended", "--json", handle.name)
        self.assertEqual((data["format"], data["trailing_bytes"]), ("PNG", 5))

    def test_exif_without_data_returns_failure_code(self):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"\xff\xd8\xff\xe0\x00\x04\x00\x00\xff\xd9")
        self.addCleanup(os.unlink, handle.name)
        code, data = run_json("exif", "--json", handle.name)
        self.assertEqual((code, data), (1, {}))


if __name__ == "__main__":
    unittest.main()
