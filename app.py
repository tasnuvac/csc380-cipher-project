"""Serve the browser interface and run the group's cipher locally."""

import hmac
import json
import secrets
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cipher import decrypt, encrypt
from security_analysis import brute_force_demo, key_combinations, max_key_entropy


WEB_DIR = Path(__file__).resolve().with_name("web")
ASSETS = {
    "/": ("index.html", "text/html"),
    "/styles.css": ("styles.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
    "/security.js": ("security.js", "text/javascript"),
}
OPERATIONS = {"encrypt": encrypt, "decrypt": decrypt}
RECEIPT_SECRET = secrets.token_bytes(32)


def encryption_receipt(plaintext, ciphertext):
    """Let the browser refer back to an eligible encryption without storing messages here."""
    pair = json.dumps([plaintext, ciphertext]).encode()
    return hmac.new(RECEIPT_SECRET, pair, "sha256").hexdigest()


def transform(data):
    if not isinstance(data, dict):
        raise ValueError("Send a message, keys, and an operation.")

    operation = data.get("operation")
    message = data.get("message")
    keys = data.get("keys")

    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise ValueError("Choose Encrypt or Decrypt.")
    if not isinstance(message, str) or not message.strip():
        raise ValueError("Enter a message to encrypt or decrypt.")
    if not isinstance(keys, list) or not all(isinstance(key, str) for key in keys):
        raise ValueError("Enter each key as a whole number.")
    for number, key in enumerate(keys, start=1):
        if not key.strip():
            raise ValueError(f"Enter a value for Key {number}.")

    result, steps = OPERATIONS[operation](message, keys)
    response = {"result": result, "steps": steps}
    if operation == "encrypt" and len(keys) == 3 and len(steps) >= 3:
        response["receipt"] = encryption_receipt(message, result)
    return response


def security_stats(data):
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise ValueError("Send the list of key fields.")
    count = len(data["keys"])
    # Send the exact count as text, even when it exceeds JavaScript's integer precision.
    combinations = Decimal(key_combinations(count))
    return {
        "key_count": count,
        "combinations": f"{combinations:,f}",
        "entropy_bits": max_key_entropy(count),
    }


def run_demo(data):
    if not isinstance(data, dict):
        raise ValueError("Encrypt the current message first.")
    plaintext = data.get("plaintext")
    ciphertext = data.get("ciphertext")
    receipt = data.get("receipt")
    if not all(isinstance(value, str) for value in (plaintext, ciphertext, receipt)):
        raise ValueError("Encrypt the current message first.")
    if not hmac.compare_digest(receipt.encode(), encryption_receipt(plaintext, ciphertext).encode()):
        raise ValueError("Encrypt the current message again before running the demo.")
    return brute_force_demo(plaintext, ciphertext)


JSON_ROUTES = {
    "/api/transform": transform,
    "/api/security/stats": security_stats,
    "/api/security/demo": run_demo,
}


class CipherHandler(BaseHTTPRequestHandler):
    def send_content(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data):
        self.send_content(status, "application/json", json.dumps(data).encode("utf-8"))

    def do_GET(self):
        asset = ASSETS.get(self.path)
        if asset is None:
            self.send_error(404)
            return

        filename, content_type = asset
        self.send_content(200, content_type, (WEB_DIR / filename).read_bytes())

    def do_POST(self):
        handler = JSON_ROUTES.get(self.path)
        if handler is None:
            self.send_error(404)
            return
        if self.headers.get_content_type() != "application/json":
            self.send_json(415, {"error": "Send the cipher inputs as JSON."})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                raise ValueError
            data = json.loads(self.rfile.read(length))
        except ValueError:
            self.send_json(400, {"error": "The cipher inputs could not be read."})
            return

        try:
            result = handler(data)
        except ValueError as error:
            self.send_json(400, {"error": str(error)})
        else:
            self.send_json(200, result)


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8000), CipherHandler) as server:
        print("Cipher demo running at http://127.0.0.1:8000", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
