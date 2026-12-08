"""
cipher.py  -  Multi-key shifting substitution cipher (core algorithm)

HOW IT WORKS
    Each letter is shifted forward in the alphabet by an amount taken from a
    list of keys. The keys are used in order and then repeat:
        letter 1 -> key 1, letter 2 -> key 2, letter 3 -> key 3,
        letter 4 -> key 1, ...   (the key sequence wraps around)

    Encrypt:  C = (P + key) mod 26
    Decrypt:  P = (C - key) mod 26
    (P and C are letter positions: A=0, B=1, ... Z=25)

GROUP RULES
    - At least 3 keys, each a whole number from 1 to 25
    - Upper/lower case is preserved
    - Non-letters (spaces, digits, punctuation) are left unchanged and do NOT
      use up a key, so the key sequence only advances on letters

HOW THE UI (Person 2) USES THIS FILE
    from cipher import encrypt, decrypt, parse_keys, key_sequence

    keys = parse_keys("3, 7, 12")            # -> [3, 7, 12]  (raises ValueError if bad)
    cipher_text, steps = encrypt("HELLO", keys)
    plain_text, steps = decrypt(cipher_text, keys)

    Each item in `steps` is a dict with:
        number  - which letter this is (1, 2, 3, ...)
        input   - the letter before
        key     - the key used for this letter
        formula - the math, e.g. "(7 + 3) mod 26 = 10"
        output  - the letter after
"""

ALPHABET_SIZE = 26
MIN_KEYS = 3
MIN_SHIFT = 1
MAX_SHIFT = 25


def validate_keys(keys):
    """Check the keys and return them as a clean list of ints.

    Accepts ints or strings like "7" (text boxes give strings).
    Raises ValueError with a message that is safe to show in the UI.
    """
    if keys is None or len(keys) < MIN_KEYS:
        count = 0 if keys is None else len(keys)
        raise ValueError(
            f"Please enter at least {MIN_KEYS} keys (you entered {count})."
        )

    clean = []
    for k in keys:
        try:
            value = int(str(k).strip())
        except ValueError:
            raise ValueError(f"Key '{k}' is not a whole number.")
        if not MIN_SHIFT <= value <= MAX_SHIFT:
            raise ValueError(
                f"Key {value} is out of range. "
                f"Keys must be between {MIN_SHIFT} and {MAX_SHIFT}."
            )
        clean.append(value)
    return clean


def validate_sequence(sequence, key_count):
    """Check the sequence and return it as a clean list of key numbers.

    Example with 3 keys: ["1", "3", "2"] -> [1, 3, 2]
    None means "use the keys in order", so it returns [1, 2, ..., key_count].
    """
    if sequence is None:
        return list(range(1, key_count + 1))
    if not isinstance(sequence, (list, tuple)) or len(sequence) == 0:
        raise ValueError("Add at least one key to the sequence.")

    clean = []
    for item in sequence:
        try:
            number = int(str(item).strip())
        except ValueError:
            raise ValueError(f"Sequence item '{item}' is not a key number.")
        if not 1 <= number <= key_count:
            raise ValueError(
                f"The sequence uses C{number}, but there are only {key_count} keys."
            )
        clean.append(number)

    missing = [n for n in range(1, key_count + 1) if n not in clean]
    if missing:
        names = ", ".join(f"C{n}" for n in missing)
        raise ValueError(f"Add {names} to the sequence so every key is used.")
    return clean


def parse_keys(raw):
    """Turn text like "3, 7 12" into [3, 7, 12].

    Use this if the UI has a single key box instead of three separate boxes.
    """
    pieces = raw.replace(",", " ").split()
    return validate_keys(pieces)


def _is_letter(ch):
    """True only for A-Z / a-z (accented or non-English letters pass through)."""
    return ch.isascii() and ch.isalpha()


def _transform(text, keys, direction, sequence=None):
    """Shared engine. direction = +1 to encrypt, -1 to decrypt."""
    keys = validate_keys(keys)
    order = validate_sequence(sequence, len(keys))
    sign = "+" if direction == 1 else "-"

    out_chars = []
    steps = []
    letter_count = 0  # only letters advance the key sequence

    for ch in text:
        if _is_letter(ch):
            # The sequence picks which key this letter uses, then repeats
            key = keys[order[letter_count % len(order)] - 1]
            base = ord("A") if ch.isupper() else ord("a")
            in_pos = ord(ch) - base
            # Python's % always returns 0..25, even when (in_pos - key) is
            # negative, so wrap-around works with no extra code.
            out_pos = (in_pos + direction * key) % ALPHABET_SIZE
            out_ch = chr(base + out_pos)

            steps.append({
                "number": letter_count + 1,
                "input": ch,
                "key": key,
                "formula": f"({in_pos} {sign} {key}) mod 26 = {out_pos}",
                "output": out_ch,
            })
            letter_count += 1
            out_chars.append(out_ch)
        else:
            out_chars.append(ch)

    return "".join(out_chars), steps


def encrypt(text, keys, sequence=None):
    """Encrypt text. Returns (cipher_text, steps)."""
    return _transform(text, keys, +1, sequence)


def decrypt(text, keys, sequence=None):
    """Decrypt text. Returns (plain_text, steps)."""
    return _transform(text, keys, -1, sequence)


def key_sequence(text, keys, sequence=None):
    """The list of keys applied to the letters of `text`, in order.

    key_sequence("HELLO", [3, 7, 12]) -> [3, 7, 12, 3, 7]
    key_sequence("HELLO", [3, 7, 12], [1, 3, 2]) -> [3, 12, 7, 3, 12]
    """
    keys = validate_keys(keys)
    order = validate_sequence(sequence, len(keys))
    letters = sum(1 for ch in text if _is_letter(ch))
    return [keys[order[i % len(order)] - 1] for i in range(letters)]


if __name__ == "__main__":
    # Quick demo:  python cipher.py
    demo_keys = [3, 7, 12]
    message = "HELLO"

    cipher_text, steps = encrypt(message, demo_keys)
    print(f"Keys:        {demo_keys}")
    print(f"Plaintext:   {message}")
    print(f"Key sequence: {key_sequence(message, demo_keys)}")
    print(f"Ciphertext:  {cipher_text}\n")

    for s in steps:
        print(f"  letter {s['number']}: {s['input']} + key {s['key']:>2}  "
              f"{s['formula']}  ->  {s['output']}")

    plain_text, _ = decrypt(cipher_text, demo_keys)
    print(f"\nDecrypted:   {plain_text}")

    # Same keys with a custom sequence: C1 C3 C2 C2 C3 C1
    demo_sequence = [1, 3, 2, 2, 3, 1]
    cipher_text, _ = encrypt("MEET ME AT NOON", [4, 9, 15], demo_sequence)
    print(f"\nSequence C1C3C2C2C3C1 with keys [4, 9, 15]: MEET ME AT NOON -> {cipher_text}")