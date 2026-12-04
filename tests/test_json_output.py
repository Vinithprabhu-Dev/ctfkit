import base64
import hashlib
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


class CrackerJsonTests(unittest.TestCase):
    def test_freq(self):
        _, data = run_json("freq", "--json", "hello world")
        self.assertEqual(data["counts"]["l"], 3)
        self.assertEqual(data["letters"], 10)
        self.assertIn("index_of_coincidence", data)

    def test_caesar_brute(self):
        _, data = run_json("caesar", "--brute", "--top", "1", "--json", "Khoor Zruog, wklv lv d whvw")
        best = data["candidates"][0]
        self.assertEqual(best["shift"], 3)
        self.assertEqual(best["plaintext"], "Hello World, this is a test")

    def test_affine_brute(self):
        from ctfkit.classical import affine
        cipher = affine("meet me at the old bridge at midnight", 5, 8)
        _, data = run_json("affine", "--brute", "--top", "1", "--json", cipher)
        best = data["candidates"][0]
        self.assertEqual((best["a"], best["b"]), (5, 8))
        self.assertEqual(best["plaintext"], "meet me at the old bridge at midnight")

    def test_vigenere_crack(self):
        from ctfkit.classical import vigenere
        from tests.test_classical import SAMPLE
        cipher = vigenere(SAMPLE, "lemon")
        _, data = run_json("vigenere-crack", "--json", cipher)
        self.assertEqual(data["key"], "lemon")
        self.assertEqual(data["key_length"], 5)
        self.assertEqual(data["plaintext"], SAMPLE)

    def test_xor_single(self):
        from ctfkit.xorcrypt import xor_bytes
        enc = xor_bytes(b"meet me at the old bridge at midnight", b"\x2a")
        _, data = run_json("xor", "--single", "--json", "--hex", enc.hex())
        best = data["candidates"][0]
        self.assertEqual(best["key"], "0x2a")
        self.assertEqual(best["plaintext"], "meet me at the old bridge at midnight")

    def test_xor_crack(self):
        from ctfkit.xorcrypt import xor_bytes
        from tests.test_xorcrypt import PLAIN
        enc = xor_bytes(PLAIN, b"ICE")
        _, data = run_json("xor", "--crack", "--json", "--hex", enc.hex())
        self.assertEqual(data["key"], "ICE")
        self.assertEqual(data["key_hex"], "494345")
        self.assertEqual(data["plaintext"], PLAIN.decode("latin-1"))

    def test_railfence_brute(self):
        from ctfkit.transposition import railfence_encrypt
        cipher = railfence_encrypt("defend the east wall of the castle tonight", 3)
        _, data = run_json("railfence", "--brute", "--top", "1", "--json", cipher)
        best = data["candidates"][0]
        self.assertEqual(best["rails"], 3)
        self.assertEqual(best["plaintext"], "defend the east wall of the castle tonight")




class ExtraJsonTests(unittest.TestCase):
    def test_bacon(self):
        _, data = run_json("bacon", "--json", "abc")
        self.assertEqual(data["mode"], "encode")
        self.assertEqual(data["result"], "aaaaa aaaab aaaba")
        _, data = run_json("bacon", "--json", "-d", "aaaaa aaaab aaaba")
        self.assertEqual(data["result"], "abc")

    def test_morse(self):
        _, data = run_json("morse", "--json", "sos")
        self.assertEqual(data["result"], "... --- ...")
        _, data = run_json("morse", "--json", "-d", "... --- ...")
        self.assertEqual(data["result"], "sos")

    def test_binstrings(self):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"\x00hello world\x00")
            path = handle.name
        _, data = run_json("strings", "--json", path)
        self.assertEqual(data["strings"][0]["text"], "hello world")
        os.unlink(path)

    def test_encoding_encode(self):
        _, data = run_json("encode", "--json", "base64", "hi")
        self.assertEqual(data["result"], "aGk=")

    def test_encoding_decode_auto(self):
        _, data = run_json("decode", "--json", "auto", "aGk=")
        self.assertTrue(any(r["scheme"] == "base64" for r in data["found"]))

    def test_hashing(self):
        _, data = run_json("hash", "--json", "abc")
        self.assertEqual(data["digest"], hashlib.sha256(b"abc").hexdigest())

    def test_crack(self):
        import hashlib
        digest = hashlib.md5(b"secret").hexdigest()
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("secret\n")
            path = handle.name
        _, data = run_json("crack", "--json", digest, path)
        self.assertTrue(data["found"])
        self.assertEqual(data["password"], "secret")
        os.unlink(path)

    def test_hexdump(self):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"\x01\x02\x03")
            path = handle.name
        _, data = run_json("hexdump", "--json", path)
        self.assertEqual(data["hex"], "010203")
        os.unlink(path)

    def test_unwrap(self):
        _, data = run_json("unwrap", "--json", "YUdrPQ==")
        self.assertEqual(data["layers"][:2], ["base64", "base64"])
        self.assertTrue(data["result"])

    def test_cyclic(self):
        _, data = run_json("cyclic", "--json", "8")
        self.assertEqual(data["pattern"], "aaaabaaa")
        _, data = run_json("cyclic", "--json", "-f", "baaa")
        self.assertEqual(data["offset"], 4)

    def test_grids(self):
        _, data = run_json("grid", "--json", "playfair", "hello", "-k", "key")
        self.assertEqual(data["cipher"], "playfair")

    def test_pngchunks(self):
        from tests.pngfixtures import make_png
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(make_png(1, 1, [b"\x00\x00\x00"]))
            path = handle.name
        _, data = run_json("pngchunks", "--json", path)
        self.assertFalse(data["truncated"])
        self.assertEqual(data["chunks"][0]["type"], "IHDR")
        self.assertEqual(data["chunks"][0]["ihdr"]["width"], 1)
        os.unlink(path)

    def test_lsb_scan(self):
        from ctfkit import lsb, pixels
        from tests.pngfixtures import make_png
        image = pixels.load(make_png(4, 4, [b"\x00" * 12] * 4))
        hidden = lsb.embed(image, b"flag")
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(pixels.encode_png(hidden))
            path = handle.name
        _, data = run_json("lsb", "--json", "--scan", path)
        self.assertTrue(data["found"])
        os.unlink(path)

    def test_rsa_factor(self):
        _, data = run_json("rsa", "factor", "--json", "3233")
        self.assertTrue(data["found"])
        self.assertEqual(sorted((data["p"], data["q"])), [53, 61])


if __name__ == "__main__":
    unittest.main()
