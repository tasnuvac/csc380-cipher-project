import unittest

from security_analysis import brute_force_demo, key_combinations, max_key_entropy


class TestSecurityAnalysis(unittest.TestCase):

    def test_key_combinations(self):
        self.assertEqual(key_combinations(3), 15_625)
        self.assertEqual(key_combinations(4), 390_625)

    def test_max_key_entropy(self):
        self.assertAlmostEqual(max_key_entropy(3), 13.931569, places=6)
        self.assertAlmostEqual(max_key_entropy(4), 18.575425, places=6)

    def test_invalid_key_counts(self):
        for count in (2, 3.5, "3"):
            with self.subTest(count=count), self.assertRaises(ValueError):
                key_combinations(count)

    def test_three_matching_letters_are_not_a_full_match(self):
        # AAA -> BCD fits shifts (1, 2, 3), but the fourth A must then become B.
        with self.assertRaises(ValueError):
            brute_force_demo("AAAA", "BCDX")
