import json
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread

from app import CipherHandler


class TestBackendIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Port 0 lets the OS pick a free port, even if the demo is running.
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), CipherHandler)
        cls.thread = Thread(target=cls.server.serve_forever)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def setUp(self):
        self.payload = {
            "operation": "encrypt",
            "message": " Z-a!",
            "keys": [" 2 ", "1", "5"],
        }

    def post(self, body, content_type="application/json", path="/api/transform"):
        connection = HTTPConnection(*self.server.server_address, timeout=5)
        try:
            connection.request("POST", path, body, {"Content-Type": content_type})
            response = connection.getresponse()
            return response.status, json.load(response)
        finally:
            connection.close()

    def test_six_key_round_trip_returns_text_and_decryption_steps(self):
        request = dict(self.payload, message=" Z-a!BcDe", keys=[" 2 ", "1", "5", "3", "4", "7"])
        status, data = self.post(json.dumps(request))
        self.assertEqual(status, 200)
        self.assertEqual(data["result"], " B-b!GfHl")

        decryption = dict(request, operation="decrypt", message=data["result"])
        status, data = self.post(json.dumps(decryption))
        self.assertEqual(status, 200)
        self.assertEqual(data["result"], request["message"])
        self.assertEqual(len(data["steps"]), 6)
        self.assertEqual(data["steps"][0], {
            "number": 1, "input": "B", "key": 2,
            "formula": "(1 - 2) mod 26 = 25", "output": "Z",
        })

    def test_transform_accepts_a_message_without_english_letters(self):
        request = dict(self.payload, message="é! 42")
        status, data = self.post(json.dumps(request))
        self.assertEqual(status, 200)
        self.assertEqual(data, {"result": "é! 42", "steps": []})

    def test_invalid_transform_fields_return_400_with_a_hint(self):
        cases = [
            ("operation", "reverse", "Encrypt or Decrypt"),
            ("message", " \n\t", "message"),
            ("message", 123, "message"),
            ("keys", "3, 7, 12", "key"),
            ("keys", [3, 7, 12], "key"),
            ("keys", ["3", " ", "12"], "Key 2"),
            ("keys", ["3", "7", "26"], "range"),
        ]
        for field, value, hint in cases:
            with self.subTest(field=field, value=value):
                request = {**self.payload, field: value}
                status, data = self.post(json.dumps(request))
                self.assertEqual(status, 400)
                self.assertIn(hint, data["error"])

    def test_missing_malformed_or_non_object_json_returns_400(self):
        for body in ("", "{", "[]"):
            with self.subTest(body=body):
                status, data = self.post(body)
                self.assertEqual(status, 400)
                self.assertTrue(data["error"])

    def test_unsupported_content_type_returns_415(self):
        status, data = self.post(json.dumps(self.payload), content_type="text/plain")
        self.assertEqual(status, 415)
        self.assertTrue(data["error"])

    def test_stats_return_the_exact_combination_count_as_text(self):
        cases = [(3, "15,625"), (4, "390,625"), (5, "9,765,625"), (12, "59,604,644,775,390,625")]
        for count, combinations in cases:
            with self.subTest(count=count):
                body = json.dumps({"keys": [""] * count})
                status, data = self.post(body, path="/api/security/stats")
                self.assertEqual(status, 200)
                self.assertEqual(data["key_count"], count)
                self.assertEqual(data["combinations"], combinations)

    def test_stats_reject_missing_or_too_few_key_fields(self):
        for payload in [{}, {"keys": ["1", "2"]}]:
            with self.subTest(payload=payload):
                status, data = self.post(json.dumps(payload), path="/api/security/stats")
                self.assertEqual(status, 400)
                self.assertTrue(data["error"])

    def test_demo_returns_the_recovered_message_keys_attempts_and_time(self):
        cases = [
            ("A!b Z", [1, 1, 1], 1),
            ("Park at 9!", [2, 1, 3], 628),
            (" éZ!a\nBz ", [25, 25, 25], 15_625),
            (" éZ!a\nBz ", [1, 1, 1, 1], 1),
            ("Park at 9!", [2, 1, 3, 4], 15_679),
            ("éZ-a!B cD", [2, 1, 3, 4, 5], 391_955),
        ]
        for message, keys, attempts in cases:
            with self.subTest(keys=keys):
                request = dict(self.payload, message=message, keys=[str(k) for k in keys])
                status, encrypted = self.post(json.dumps(request))
                self.assertEqual(status, 200)
                self.assertTrue(encrypted.get("receipt"), "Eligible encryption must enable the attack")
                pair = {
                    "plaintext": message,
                    "ciphertext": encrypted["result"],
                    "key_count": len(keys),
                    "receipt": encrypted["receipt"],
                }
                status, recovered = self.post(json.dumps(pair), path="/api/security/demo")
                self.assertEqual(status, 200)
                self.assertEqual(recovered["plaintext"], message)
                self.assertEqual(recovered["keys"], keys)
                self.assertEqual(recovered["attempts"], attempts)
                self.assertEqual(recovered["total_combinations"], 25 ** len(keys))
                self.assertGreater(recovered["seconds"], 0)

    def test_ineligible_transforms_do_not_issue_a_demo_receipt(self):
        for changes in [
            {"message": "éZ-9a"},
            {"message": "é-A!b C", "keys": ["1"] * 4},
            {"message": "éAB-CD", "keys": ["1"] * 5},
            {"message": "ABCDEF", "keys": ["1"] * 6},
            {"operation": "decrypt"},
        ]:
            with self.subTest(changes=changes):
                request = {**self.payload, "message": "aBc", **changes}
                status, data = self.post(json.dumps(request))
                self.assertEqual(status, 200)
                self.assertNotIn("receipt", data)

    def test_demo_requires_a_receipt_for_the_same_ciphertext_and_key_count(self):
        message = "aBcD"
        status, data = self.post(json.dumps(dict(self.payload, message=message)))
        self.assertEqual(status, 200)
        pair = {"plaintext": message, "ciphertext": data["result"], "receipt": data["receipt"]}
        for changes in [{"receipt": None}, {"ciphertext": "edited"}, {"key_count": 4}, {"key_count": 5}]:
            with self.subTest(changes=changes):
                status, error = self.post(json.dumps({**pair, **changes}), path="/api/security/demo")
                self.assertEqual(status, 400)
                self.assertTrue(error["error"])
