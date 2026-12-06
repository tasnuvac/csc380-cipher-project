"""
test_cipher.py  -  run with:  python test_cipher.py
Every line should end in "ok" and the last line should say "OK".
"""

import unittest

from cipher import encrypt, decrypt, parse_keys, key_sequence, validate_keys

KEYS = [3, 7, 12]


class TestEncryptDecrypt(unittest.TestCase):

    def test_known_example(self):
        # H+3=K  E+7=L  L+12=X  L+3=O  O+7=V
        self.assertEqual(encrypt("HELLO", KEYS)[0], "KLXOV")

    def test_decrypt_known_example(self):
        self.assertEqual(decrypt("KLXOV", KEYS)[0], "HELLO")

    def test_round_trip(self):
        for text in ["HELLO", "attack at dawn", "Hello, World! 123", "", "zzzzzz"]:
            cipher_text, _ = encrypt(text, KEYS)
            self.assertEqual(decrypt(cipher_text, KEYS)[0], text)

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

    def test_wrap_around_z(self):
        # Z is position 25; 25 + 3 = 28 -> 28 mod 26 = 2 -> C
        self.assertEqual(encrypt("Z", KEYS)[0], "C")

    def test_wrap_around_decrypt(self):
        # A is position 0; 0 - 3 = -3 -> -3 mod 26 = 23 -> X
        self.assertEqual(decrypt("A", KEYS)[0], "X")

    def test_case_preserved(self):
        self.assertEqual(encrypt("Hello", KEYS)[0], "Klxov")

    def test_non_letters_unchanged(self):
        self.assertEqual(encrypt("1 2, 3!", KEYS)[0], "1 2, 3!")

    def test_key_does_not_advance_on_non_letters(self):
        # Spaces in between must not change which key each LETTER gets.
        self.assertEqual(
            encrypt("HE LLO", KEYS)[0].replace(" ", ""),
            encrypt("HELLO", KEYS)[0],
        )

    def test_non_english_letters_pass_through(self):
        self.assertEqual(encrypt("é", KEYS)[0], "é")

    def test_empty_text(self):
        self.assertEqual(encrypt("", KEYS), ("", []))

    def test_more_than_three_keys(self):
        keys = [1, 2, 3, 4]
        cipher_text, _ = encrypt("AAAAA", keys)
        self.assertEqual(cipher_text, "BCDEB")  # 5th letter reuses key 1
        self.assertEqual(decrypt(cipher_text, keys)[0], "AAAAA")


class TestSteps(unittest.TestCase):

    def test_steps_content(self):
        _, steps = encrypt("HI", KEYS)
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[0], {
            "number": 1, "input": "H", "key": 3,
            "formula": "(7 + 3) mod 26 = 10", "output": "K",
        })
        self.assertEqual(steps[1]["key"], 7)

    def test_steps_skip_non_letters(self):
        _, steps = encrypt("A B", KEYS)
        self.assertEqual(len(steps), 2)

    def test_key_sequence(self):
        self.assertEqual(key_sequence("HELLO", KEYS), [3, 7, 12, 3, 7])
        self.assertEqual(key_sequence("H E", KEYS), [3, 7])


class TestKeyValidation(unittest.TestCase):

    def test_too_few_keys(self):
        with self.assertRaises(ValueError):
            encrypt("HELLO", [3, 7])

    def test_no_keys(self):
        with self.assertRaises(ValueError):
            encrypt("HELLO", [])

    def test_key_too_big(self):
        with self.assertRaises(ValueError):
            validate_keys([3, 7, 26])

    def test_key_zero(self):
        with self.assertRaises(ValueError):
            validate_keys([0, 7, 12])

    def test_key_negative(self):
        with self.assertRaises(ValueError):
            validate_keys([3, -7, 12])

    def test_key_not_a_number(self):
        with self.assertRaises(ValueError):
            validate_keys([3, "abc", 12])

    def test_key_blank(self):
        with self.assertRaises(ValueError):
            validate_keys([3, "", 12])

    def test_key_decimal(self):
        with self.assertRaises(ValueError):
            validate_keys([3, "7.5", 12])

    def test_string_keys_from_text_boxes(self):
        self.assertEqual(validate_keys(["3", " 7 ", "12"]), [3, 7, 12])

    def test_parse_keys(self):
        self.assertEqual(parse_keys("3, 7, 12"), [3, 7, 12])
        self.assertEqual(parse_keys("3 7 12"), [3, 7, 12])
        self.assertEqual(parse_keys("3,7,12"), [3, 7, 12])

    def test_parse_keys_bad(self):
        with self.assertRaises(ValueError):
            parse_keys("3, 7")


if __name__ == "__main__":
    unittest.main(verbosity=2)
