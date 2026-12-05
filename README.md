# CSC 380 substitution cipher

## Run the demo

Run `python3 app.py` from this directory and open [the cipher demo](http://127.0.0.1:8000) in your browser. The server uses Python’s standard library and runs locally. Press Ctrl+C in the terminal to stop it.

## Live demo

1. Click **Encrypt** with the prefilled message `HELLO` and keys `3`, `7`, and `12`. The result is `KLXOV`, and the table shows the applied key sequence `3 → 7 → 12 → 3 → 7`.
2. Click **Use output as input**, then **Decrypt**. The result returns to `HELLO`, and the table shows the same keys being subtracted.
3. Change Key 1 to `26` and click **Encrypt** to show the validation message. Valid keys are whole numbers from `1` to `25`. Use **Add key** to try a longer sequence.

Only English letters advance the key sequence. The cipher preserves letter case and copies spaces, punctuation, and other characters as entered.

Run `python3 -m unittest -v` to check the cipher algorithm.
