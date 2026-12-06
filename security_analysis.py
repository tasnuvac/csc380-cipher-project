"""Show the key space and repeating shifts in the CSC 380 cipher."""

from itertools import product
from math import log2
from time import perf_counter

from cipher import MAX_SHIFT, MIN_KEYS, MIN_SHIFT, decrypt, encrypt


SAMPLE_PLAINTEXT = "HELLO"
SAMPLE_CIPHERTEXT = "KLXOV"


def key_combinations(key_count):
    """Count ordered sequences of valid shifts, allowing repeated values."""
    if not isinstance(key_count, int) or key_count < MIN_KEYS:
        raise ValueError(f"The number of keys must be a whole number of at least {MIN_KEYS}.")
    choices = MAX_SHIFT - MIN_SHIFT + 1
    return choices ** key_count


def max_key_entropy(key_count):
    """Return the entropy in bits when every key sequence is equally likely."""
    return log2(key_combinations(key_count))


def brute_force_demo():
    """Find the three shifts for the README example by matching its known plaintext."""
    shifts = range(MIN_SHIFT, MAX_SHIFT + 1)
    start = perf_counter()
    for attempt, keys in enumerate(product(shifts, repeat=3), start=1):
        plaintext, _ = decrypt(SAMPLE_CIPHERTEXT, keys)
        if plaintext == SAMPLE_PLAINTEXT:
            return keys, attempt, perf_counter() - start
    raise ValueError("No three-key sequence produced the sample plaintext.")


if __name__ == "__main__":
    print(f"Possible three-key sequences = {key_combinations(3):,}")
    print(f"Maximum three-key entropy = {max_key_entropy(3):.2f} bits")

    keys, attempts, seconds = brute_force_demo()
    print(f"Sample ciphertext = {SAMPLE_CIPHERTEXT}")
    print(f"Match condition = decrypted text equals {SAMPLE_PLAINTEXT!r} exactly")
    print(f"Recovered keys = {keys} in {attempts:,} attempts ({seconds:.6f} seconds)")

    repeated = "AAA AAA AAA"
    ciphertext, _ = encrypt(repeated, keys)
    print(f"Repeating shifts with {keys}: {repeated} -> {ciphertext}")
