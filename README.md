# CSC 380 substitution cipher

## Run the demo

Run `python3 app.py` from this directory and open [the cipher demo](http://127.0.0.1:8000) in your browser. The server uses Python’s standard library and runs locally. Press Ctrl+C in the terminal to stop it.

## Live demo

1. Click **Encrypt** with the prefilled message `HELLO` and keys `3`, `7`, and `12`. The result is `KLXOV`, and the table shows the applied key sequence `3 → 7 → 12 → 3 → 7`.
2. Click **Use output as input**, then **Decrypt**. The result returns to `HELLO`, and the table shows the same keys being subtracted.
3. Change Key 1 to `26` and click **Encrypt** to show the validation message. Valid keys are whole numbers from `1` to `25`. Use **Add key** to try a longer sequence.

Only English letters advance the key sequence. The cipher preserves letter case and copies spaces, punctuation, and other characters as entered.

Run `python3 -m unittest -v` to run all project tests.

## Security analysis

Run `python3 security_analysis.py` to reproduce both examples. The script uses the same cipher functions as the web demo.

- **Brute force.** Each of the `n` key positions has 25 choices. Order matters and values can repeat, giving `25 ** n` sequences. Independent, uniformly random shifts give the maximum entropy of `n * log2(25)` bits. For three keys, that is 15,625 possibilities and 13.93 bits. Trying triples in order from `(1, 1, 1)`, the demo finds `(3, 7, 12)` on attempt 1,412. It recognizes the match because decrypting `KLXOV` gives the known word `HELLO` exactly. The word covers all three key positions, so only one triple matches.
- **Repeating shifts and frequency analysis.** With keys `(3, 7, 12)`, `AAA AAA AAA` becomes `DHM DHM DHM`. Spaces stay in place and each group starts at the same key position. With a three-key period, letters 1, 4, 7, and so on all use one shift. Given enough English text, the letter frequencies in each such group can be compared with English frequencies to estimate its shift.
- **Known plaintext.** With `A = 0`, each aligned pair of letters gives its shift directly as `(ciphertext position - plaintext position) % 26`. In the demo, `H` becoming `K` gives `(10 - 7) % 26 = 3`. The first three letter pairs reveal the entire three-key sequence.
- **Limits for modern encryption.** Every message starts at the first shift. Reusing the keys exposes matching prefixes, and the ciphertext preserves spaces, punctuation, and case. There is also no authentication to detect changes to a message. The teaching interface's step table explicitly shows both letters and the shift, so sharing that table reveals the transformation directly.
