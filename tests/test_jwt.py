import base64
import json
import unittest

from ctfkit import jwt


def b64(obj):
    raw = json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make(header, payload, sig="c2ln"):
    return "%s.%s.%s" % (b64(header), b64(payload), sig)


class JwtTests(unittest.TestCase):
    def test_decode(self):
        token = make({"alg": "HS256", "typ": "JWT"}, {"sub": "1"})
        header, payload, sig = jwt.decode(token)
        self.assertEqual(header["alg"], "HS256")
        self.assertEqual(payload, {"sub": "1"})
        self.assertEqual(sig, b"sig")

    def test_malformed_parts(self):
        with self.assertRaises(ValueError):
            jwt.decode("a.b")

    def test_bad_json(self):
        bad = "%s.%s.x" % (base64.urlsafe_b64encode(b"nope").decode(), b64({}))
        with self.assertRaises(ValueError):
            jwt.decode(bad)

    def test_alg_none_flagged(self):
        h, p, s = jwt.decode(make({"alg": "none"}, {"exp": 9999999999}, ""))
        self.assertTrue(any("unsigned" in w for w in jwt.audit(h, p, s, now=1)))

    def test_expired_flagged(self):
        h, p, s = jwt.decode(make({"alg": "RS256"}, {"exp": 100}))
        warnings = jwt.audit(h, p, s, now=200)
        self.assertTrue(any("expired 100 seconds ago" in w for w in warnings))

    def test_missing_exp_flagged(self):
        h, p, s = jwt.decode(make({"alg": "RS256"}, {}))
        self.assertTrue(any("never expires" in w for w in jwt.audit(h, p, s, now=1)))

    def test_nbf_in_future(self):
        h, p, s = jwt.decode(make({"alg": "RS256"}, {"exp": 500, "nbf": 300}))
        self.assertTrue(any("not valid yet" in w for w in jwt.audit(h, p, s, now=100)))

    def test_clean_token_has_no_warnings(self):
        h, p, s = jwt.decode(make({"alg": "RS256"}, {"exp": 500}))
        self.assertEqual(jwt.audit(h, p, s, now=100), [])


if __name__ == "__main__":
    unittest.main()
