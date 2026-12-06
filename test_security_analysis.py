import unittest

from security_analysis import brute_force_demo, key_combinations, max_key_entropy


class TestSecurityAnalysis(unittest.TestCase):

    def test_each_key_position_has_25_possible_shifts(self):
        self.assertEqual(key_combinations(3), 15_625)
        self.assertEqual(key_combinations(4), 390_625)

    def test_maximum_entropy_in_bits_for_three_and_four_keys(self):
        self.assertAlmostEqual(max_key_entropy(3), 13.931569, places=6)
        self.assertAlmostEqual(max_key_entropy(4), 18.575425, places=6)

    def test_combination_count_requires_an_integer_of_at_least_three(self):
        for count in (2, 3.5, "3"):
            with self.subTest(count=count), self.assertRaises(ValueError):
                key_combinations(count)

    def test_recovery_checks_the_full_message_after_the_first_key_cycle(self):
        # Both pairs match the first cycle, but the next A must encrypt to B.
        for count, ciphertext in [(3, "BCDX"), (4, "BCDEX")]:
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "reproduced"):
                brute_force_demo("A" * len(ciphertext), ciphertext, count)
