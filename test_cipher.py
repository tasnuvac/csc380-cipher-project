"""Core cipher tests. Run with python3 -m unittest -v test_cipher."""

import unittest

from cipher import encrypt, decrypt, parse_keys, key_sequence, validate_keys

KEYS = [3, 7, 12]


class TestEncryptionAndDecryption(unittest.TestCase):

    def test_readme_example_in_both_directions(self):
        self.assertEqual(encrypt("HELLO", KEYS)[0], "KLXOV")
        self.assertEqual(decrypt("KLXOV", KEYS)[0], "HELLO")

    def test_round_trip_preserves_case_spacing_and_punctuation(self):
        plain = "Hello, World! 123"
        encoded, _ = encrypt(plain, KEYS)
        self.assertEqual(encoded, "Klxov, Iryxg! 123")
        self.assertEqual(decrypt(encoded, KEYS)[0], plain)

    def test_wraparound_with_mixed_text_and_boundary_keys(self):
        keys = [1, 25, 2]
        plain = " z-Aé9y!\nZ "
        # Only z, A, y, Z take shifts: +1, +25, +2, +1.
        encoded = " a-Zé9a!\nA "
        self.assertEqual(encrypt(plain, keys)[0], encoded)
        self.assertEqual(decrypt(encoded, keys)[0], plain)

    def test_long_multiline_round_trip(self):
        plain = "Meet me at 9.\n" * 300
        encoded, steps = encrypt(plain, KEYS)
        self.assertEqual(len(steps), 8 * 300)
        self.assertEqual(decrypt(encoded, KEYS)[0], plain)

    def test_text_without_english_letters_passes_through(self):
        text = "é 1, 2!"
        self.assertEqual(encrypt(text, KEYS), (text, []))

    def test_empty_message_returns_no_steps(self):
        self.assertEqual(encrypt("", KEYS), ("", []))
        self.assertEqual(decrypt("", KEYS), ("", []))


class TestKeySequenceAndStepTable(unittest.TestCase):

    def test_all_four_keys_are_used_before_repeating(self):
        keys = [1, 2, 3, 4]
        cipher_text, _ = encrypt("AAAAA", keys)
        self.assertEqual(cipher_text, "BCDEB")  # 5th letter reuses key 1
        self.assertEqual(decrypt(cipher_text, keys)[0], "AAAAA")

    def test_step_records_position_key_formula_and_output(self):
        _, steps = encrypt("HI", KEYS)
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[0], {
            "number": 1, "input": "H", "key": 3,
            "formula": "(7 + 3) mod 26 = 10", "output": "K",
        })
        self.assertEqual(steps[1]["key"], 7)

    def test_only_english_letters_advance_the_steps_and_keys(self):
        _, steps = encrypt("H é!2E", KEYS)
        self.assertEqual(
            [(step["number"], step["input"], step["key"]) for step in steps],
            [(1, "H", 3), (2, "E", 7)],
        )

    def test_key_sequence_repeats_across_word_boundaries(self):
        self.assertEqual(key_sequence("HE LLO", KEYS), [3, 7, 12, 3, 7])


class TestInputValidation(unittest.TestCase):

    def test_encrypt_requires_at_least_three_keys(self):
        for keys in ([], [3, 7]):
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                encrypt("HELLO", keys)

    def test_shifts_outside_1_to_25_are_rejected(self):
        for shift in (-7, 0, 26):
            with self.subTest(shift=shift), self.assertRaises(ValueError):
                validate_keys([3, shift, 12])

    def test_each_key_must_be_a_whole_number(self):
        for value in ("", "abc", "7.5"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_keys([3, value, 12])

    def test_numeric_text_fields_are_trimmed_and_converted(self):
        self.assertEqual(validate_keys(["3", " 7 ", "12"]), [3, 7, 12])

    def test_parse_keys_accepts_commas_and_spaces(self):
        for text in ("3, 7, 12", "3 7 12", "3,7,12"):
            with self.subTest(text=text):
                self.assertEqual(parse_keys(text), KEYS)

    def test_parse_keys_rejects_an_incomplete_sequence(self):
        with self.assertRaises(ValueError):
            parse_keys("3, 7")


if __name__ == "__main__":
    unittest.main(verbosity=2)
