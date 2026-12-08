# CSC 380 substitution cipher

## Run the demo

Run `python3 app.py` from this directory and open [the cipher demo](http://127.0.0.1:8000) in your browser. The server uses Python’s standard library and runs locally. Press Ctrl+C in the terminal to stop it.

## Live demo

1. With **Encrypt** selected, the prefilled message `HELLO`, keys `3`, `7`, and `12`, and the sequence `C1 C2 C3`, the result is `KLXOV`, and the table shows the applied key sequence `3 → 7 → 12 → 3 → 7`.
2. Switch to **Decrypt** and enter `KLXOV`. The result returns to `HELLO`, and the table shows the same keys being subtracted.
3. Change Key 1 to `26` to show the validation message. Valid keys are whole numbers from `1` to `25`. Use **+ Add key** to try a longer sequence.
4. Click **Clear** under Sequence and use the **+ C1 / + C2 / + C3** buttons to set a custom order, such as `C1 C3 C2 C2 C3 C1`. Every key must be used at least once.
5. Click **Next →** to step through each letter. The **Key Alphabets** tab highlights the plain letter, the key being used, and the new letter.

Only English letters advance the key sequence. The cipher preserves letter case and copies spaces, punctuation, and other characters as entered.

Run `python3 -m unittest -v` to run all project tests.

## Security analysis

Encrypt your own message, open **Security Analysis**, and click **Run Attack**. Use three to five keys and include enough English letters for every key in the sequence to be used. The panel shows the maximum attempts before the search, then reports the actual attempts, elapsed search time, and percentage of combinations tried. Changing the message, keys, or sequence clears the previous result. Encryption and decryption also accept six or more keys. At those lengths the search space is too large for the interactive attack.

After updating the project while the server is running, stop it with Ctrl+C, run `python3 app.py` again, and reload the page. The server reads the web files on each request and loads the Python code at startup.

For a terminal demonstration, run `python3 security_analysis.py` and enter a message and three to five shifts.

- **Brute force.** Each of the `n` key positions has 25 choices, giving `25 ** n` ordered key combinations. Three keys give 15,625 possible combinations, four give 390,625, and five give 9,765,625. The attack assumes the sequence is known and only guesses the key values. The demo tries combinations in order, checking the first English letter for each key position. When those letters match, it decrypts the entire ciphertext and compares it with the original message. The reported time measures the search on the server.
- **Repeating shifts and frequency analysis.** With keys `(3, 7, 12)` and the sequence `C1 C2 C3`, `AAA AAA AAA` becomes `DHM DHM DHM`. Spaces stay in place and each group starts at the same key position. With a three-key period, letters 1, 4, 7, and so on all use one shift. Given enough English text, the letter frequencies in each such group can be compared with English frequencies to estimate its shift.
- **Known plaintext.** With `A = 0`, each aligned pair of letters gives its shift directly as `(ciphertext position - plaintext position) % 26`. For example, `H` becoming `K` gives `(10 - 7) % 26 = 3`. The demo uses enumeration so you can see how many guesses it takes.
- **Limits for modern encryption.** Every message starts at the first shift. Reusing the keys exposes matching prefixes, and the ciphertext preserves spaces, punctuation, and case. There is also no authentication to detect changes to a message. The teaching interface's step table and key alphabets explicitly show both letters and the shift, so sharing them reveals the transformation directly.