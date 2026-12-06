"""Show the key space and repeating shifts in the CSC 380 cipher."""

from itertools import islice, product
from math import log2
from time import perf_counter

from cipher import ALPHABET_SIZE, MAX_SHIFT, MIN_KEYS, MIN_SHIFT, decrypt, encrypt, parse_keys


ATTACK_KEY_COUNTS = (3, 4, 5)


def key_combinations(key_count):
    """Count ordered sequences of valid shifts, allowing repeated values."""
    if not isinstance(key_count, int) or key_count < MIN_KEYS:
        raise ValueError(f"The number of keys must be a whole number of at least {MIN_KEYS}.")
    choices = MAX_SHIFT - MIN_SHIFT + 1
    return choices ** key_count


def max_key_entropy(key_count):
    """Return the entropy in bits when every key sequence is equally likely."""
    return log2(key_combinations(key_count))


def first_letters(text, count):
    letters = (ch for ch in text if ch.isascii() and ch.isalpha())
    return "".join(islice(letters, count))


def brute_force_demo(plaintext, ciphertext, key_count=3):
    """Try each key sequence until the full decryption matches the known text."""
    if not isinstance(key_count, int) or key_count not in ATTACK_KEY_COUNTS:
        raise ValueError("Use three to five keys for the interactive attack.")
    start = perf_counter()
    known_letters = first_letters(plaintext, key_count)
    encrypted_letters = first_letters(ciphertext, key_count)
    if len(known_letters) < key_count or len(encrypted_letters) < key_count:
        raise ValueError(f"Use at least {key_count} English letters (A–Z).")

    shifts = range(MIN_SHIFT, MAX_SHIFT + 1)
    first_cipher = ord(encrypted_letters[0].upper()) - ord("A")
    first_plain = ord(known_letters[0].upper()) - ord("A")
    for attempts, candidate in enumerate(product(shifts, repeat=key_count), start=1):
        # Reject a wrong first letter before building a decryption step table.
        if (first_cipher - candidate[0]) % ALPHABET_SIZE != first_plain:
            continue
        if decrypt(encrypted_letters, candidate)[0] == known_letters:
            recovered, _ = decrypt(ciphertext, candidate)
            if recovered == plaintext:
                return {
                    "seconds": perf_counter() - start,
                    "plaintext": recovered,
                    "keys": candidate,
                    "attempts": attempts,
                    "total_combinations": key_combinations(key_count),
                }
    raise ValueError(f"No {key_count}-key sequence reproduced the original message.")


if __name__ == "__main__":
    try:
        message = input("Message to encrypt: ")
        keys = parse_keys(input("Enter three to five shifts (1–25): "))
        ciphertext, _ = encrypt(message, keys)
        result = brute_force_demo(message, ciphertext, len(keys))
    except ValueError as error:
        raise SystemExit(str(error))
    print(f"Possible key sequences = {result['total_combinations']:,}")
    print(f"Maximum key entropy = {max_key_entropy(len(keys)):.2f} bits")
    print(f"Ciphertext = {ciphertext}")
    print(f"Recovered plaintext = {result['plaintext']}")
    print(f"Recovered keys = {result['keys']} in {result['attempts']:,} attempts ({result['seconds']:.6f} seconds)")
    print(f"Repeating shifts: AAA AAA AAA -> {encrypt('AAA AAA AAA', keys)[0]}")
