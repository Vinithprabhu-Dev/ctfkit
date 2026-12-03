import os
import unittest

from ctfkit import entropy


class EntropyTests(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(entropy.shannon(b""), 0.0)

    def test_constant_data_is_zero(self):
        self.assertEqual(entropy.shannon(b"aaaaaaaa"), 0.0)

    def test_two_symbols_is_one_bit(self):
        self.assertAlmostEqual(entropy.shannon(b"abababab"), 1.0)

    def test_all_byte_values_is_eight_bits(self):
        self.assertAlmostEqual(entropy.shannon(bytes(range(256))), 8.0)

    def test_random_bytes_are_high(self):
        self.assertGreater(entropy.shannon(os.urandom(65536)), entropy.HIGH_ENTROPY)

    def test_block_entropy_offsets(self):
        blocks = entropy.block_entropy(b"a" * 256 + bytes(range(256)), 256)
        self.assertEqual([o for o, _ in blocks], [0, 256])
        self.assertLess(blocks[0][1], blocks[1][1])

    def test_verdict_bands(self):
        self.assertIn("high", entropy.verdict(7.9))
        self.assertIn("low", entropy.verdict(1.0))


if __name__ == "__main__":
    unittest.main()
