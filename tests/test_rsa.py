import unittest

from ctfkit import rsa


def is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(n):
    n += 1
    while not is_prime(n):
        n += 1
    return n


class NumberTheoryTests(unittest.TestCase):
    def test_modinv(self):
        self.assertEqual(rsa.modinv(3, 11), 4)

    def test_modinv_missing(self):
        with self.assertRaises(ValueError):
            rsa.modinv(2, 4)

    def test_egcd(self):
        g, x, y = rsa.egcd(240, 46)
        self.assertEqual((g, 240 * x + 46 * y), (2, 2))

    def test_int_bytes_roundtrip(self):
        self.assertEqual(rsa.int_to_bytes(rsa.bytes_to_int(b"flag{x}")), b"flag{x}")

    def test_iroot(self):
        self.assertEqual(rsa.iroot(27, 3), 3)
        self.assertEqual(rsa.iroot(28, 3), 3)
        self.assertEqual(rsa.iroot(10 ** 60, 3), 10 ** 20)
        self.assertEqual(rsa.iroot(0, 5), 0)


class AttackTests(unittest.TestCase):
    def test_decrypt_roundtrip(self):
        p, q, e = 104729, 104723, 65537
        m = rsa.bytes_to_int(b"hi")
        c = pow(m, e, p * q)
        self.assertEqual(rsa.decrypt(c, p, q, e), m)

    def test_fermat_close_primes(self):
        p = next_prime(10 ** 20)
        q = next_prime(p + 10 ** 6)
        self.assertEqual(rsa.fermat_factor(p * q), (p, q))

    def test_fermat_gives_up_on_distant_primes(self):
        self.assertIsNone(rsa.fermat_factor(next_prime(10 ** 9) * next_prime(10 ** 15), max_steps=100))

    def test_small_exponent_root(self):
        m = rsa.bytes_to_int(b"small flag")
        self.assertEqual(rsa.small_exponent_root(m ** 3, 3), m)

    def test_small_exponent_root_wrapped(self):
        self.assertIsNone(rsa.small_exponent_root(1000003, 3))

    def test_common_modulus(self):
        p, q = next_prime(10 ** 18), next_prime(10 ** 18 + 12345)
        n = p * q
        m = rsa.bytes_to_int(b"shared n")
        e1, e2 = 65537, 17
        self.assertEqual(rsa.common_modulus(n, e1, e2, pow(m, e1, n), pow(m, e2, n)), m)

    def test_common_modulus_needs_coprime_exponents(self):
        with self.assertRaises(ValueError):
            rsa.common_modulus(1000, 4, 6, 1, 1)

    def test_wiener(self):
        p = next_prime(2 ** 64 + 12345)
        q = next_prime(2 ** 64 + 987654)
        n, phi = p * q, (p - 1) * (q - 1)
        d = next_prime(2 ** 20)
        while rsa.egcd(d, phi)[0] != 1:
            d = next_prime(d)
        e = rsa.modinv(d, phi)
        self.assertEqual(rsa.wiener(e, n), (p, q, d))

    def test_wiener_fails_on_normal_key(self):
        p, q = next_prime(2 ** 64), next_prime(2 ** 64 + 1000)
        self.assertIsNone(rsa.wiener(65537, p * q))


if __name__ == "__main__":
    unittest.main()
