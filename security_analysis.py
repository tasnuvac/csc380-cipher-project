"""Show the key space and repeating shifts in the CSC 380 cipher."""

from itertools import islice, product
from math import log2
from time import perf_counter

from cipher import MAX_SHIFT, MIN_KEYS, MIN_SHIFT, decrypt, encrypt, parse_keys


def key_combinations(key_count):
    """Count ordered sequences of valid shifts, allowing repeated values."""
    if not isinstance(key_count, int) or key_count < MIN_KEYS:
        raise ValueError(f"The number of keys must be a whole number of at least {MIN_KEYS}.")
    choices = MAX_SHIFT - MIN_SHIFT + 1
    return choices ** key_count


def max_key_entropy(key_count):
    """Return the entropy in bits when every key sequence is equally likely."""
    return log2(key_combinations(key_count))


def first_three_letters(text):
    letters = (ch for ch in text if ch.isascii() and ch.isalpha())
    return "".join(islice(letters, 3))


def brute_force_demo(plaintext, ciphertext):
    """Try ordered triples and verify the full decryption against the known text."""
    start = perf_counter()
    known_letters = first_three_letters(plaintext)
    encrypted_letters = first_three_letters(ciphertext)
    if len(known_letters) < 3 or len(encrypted_letters) < 3:
        raise ValueError("Use at least three English letters (A–Z).")

    shifts = range(MIN_SHIFT, MAX_SHIFT + 1)
    for attempts, candidate in enumerate(product(shifts, repeat=3), start=1):
        # One letter per key is enough to reject a candidate, even for a long message.
        if decrypt(encrypted_letters, candidate)[0] == known_letters:
            recovered, _ = decrypt(ciphertext, candidate)
            if recovered == plaintext:
                return {
                    "seconds": perf_counter() - start,
                    "plaintext": recovered,
                    "keys": candidate,
                    "attempts": attempts,
                    "total_combinations": key_combinations(len(candidate)),
                }
    raise ValueError("No three-key sequence reproduced the original message.")


if __name__ == "__main__":
    print(f"Possible three-key sequences = {key_combinations(3):,}")
    print(f"Maximum three-key entropy = {max_key_entropy(3):.2f} bits")

    try:
        message = input("Message to encrypt: ")
        keys = parse_keys(input("Enter three shifts (1–25): "))
        if len(keys) != 3:
            raise ValueError("Use exactly three keys for this demo.")
        ciphertext, _ = encrypt(message, keys)
        result = brute_force_demo(message, ciphertext)
    except ValueError as error:
        raise SystemExit(str(error))
    print(f"Ciphertext = {ciphertext}")
    print(f"Recovered plaintext = {result['plaintext']}")
    print(f"Recovered keys = {result['keys']} in {result['attempts']:,} attempts ({result['seconds']:.6f} seconds)")
    print(f"Repeating shifts: AAA AAA AAA -> {encrypt('AAA AAA AAA', keys)[0]}")
