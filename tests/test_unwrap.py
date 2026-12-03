import unittest

from ctfkit import encoding
from ctfkit.unwrap import unwrap

FLAG = "flag{layers_of_encoding}"


class UnwrapTests(unittest.TestCase):
    def test_single_layer(self):
        text = encoding.encode("base64", FLAG.encode())
        self.assertEqual(unwrap(text), (FLAG, ["base64"]))

    def test_base64_then_hex(self):
        inner = encoding.encode("hex", FLAG.encode())
        outer = encoding.encode("base64", inner.encode())
        self.assertEqual(unwrap(outer), (FLAG, ["base64", "hex"]))

    def test_url_inside_base64(self):
        inner = encoding.encode("url", b"flag{a b c}")
        outer = encoding.encode("base64", inner.encode())
        text, layers = unwrap(outer)
        self.assertEqual(text, "flag{a b c}")
        self.assertEqual(layers[0], "base64")

    def test_html_entities(self):
        self.assertEqual(unwrap("flag&#123;html&#125;")[0], "flag{html}")

    def test_plain_text_is_left_alone(self):
        self.assertEqual(unwrap("this is already readable text"), ("this is already readable text", []))

    def test_layer_limit(self):
        text = "hello there general kenobi"
        for _ in range(5):
            text = encoding.encode("base64", text.encode())
        _, layers = unwrap(text, max_layers=2)
        self.assertEqual(len(layers), 2)


if __name__ == "__main__":
    unittest.main()
