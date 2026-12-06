import json
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread

from app import CipherHandler


class TestCipherAPI(unittest.TestCase):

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

    def test_encrypt_then_decrypt(self):
        status, data = self.post(json.dumps(self.payload))
        self.assertEqual(status, 200)
        self.assertEqual(data["result"], " B-b!")

        request = dict(self.payload, operation="decrypt", message=data["result"])
        status, data = self.post(json.dumps(request))
        self.assertEqual(status, 200)
        self.assertEqual(data["result"], self.payload["message"])
        self.assertEqual(len(data["steps"]), 2)
        self.assertEqual(data["steps"][0], {
            "number": 1, "input": "B", "key": 2,
            "formula": "(1 - 2) mod 26 = 25", "output": "Z",
        })

    def test_message_without_english_letters(self):
        request = dict(self.payload, message="é! 42")
        status, data = self.post(json.dumps(request))
        self.assertEqual(status, 200)
        self.assertEqual(data, {"result": "é! 42", "steps": []})

    def test_invalid_cipher_inputs(self):
        cases = [
            ("operation", "reverse", "Encrypt or Decrypt"),
            ("message", " \n\t", "message"),
            ("message", 123, "message"),
            ("keys", "3, 7, 12", "key"),
            ("keys", [3, 7, 12], "key"),
            ("keys", ["3", " ", "12"], "Key 2"),
            ("keys", ["3", "7"], "at least"),
            ("keys", ["3", "7", "26"], "range"),
            ("keys", ["3", "7.5", "12"], "whole number"),
        ]
        for field, value, hint in cases:
            with self.subTest(field=field, value=value):
                request = {**self.payload, field: value}
                status, data = self.post(json.dumps(request))
                self.assertEqual(status, 400)
                self.assertIn(hint, data["error"])

    def test_invalid_request_body(self):
        cases = [
            ("{", "application/json", 400),
            ("", "application/json", 400),
            ("[]", "application/json", 400),
            (json.dumps(self.payload), "text/plain", 415),
        ]
        for body, content_type, expected_status in cases:
            with self.subTest(body=body, content_type=content_type):
                status, data = self.post(body, content_type)
                self.assertEqual(status, expected_status)
                self.assertTrue(data["error"])

    def test_security_stats_follow_key_count(self):
        cases = [
            (3, "15,625", 13.93),
            (4, "390,625", 18.58),
            (12, "59,604,644,775,390,625", 55.73),
        ]
        for count, combinations, bits in cases:
            with self.subTest(count=count):
                body = json.dumps({"keys": [""] * count})
                status, data = self.post(body, path="/api/security/stats")
                self.assertEqual(status, 200)
                self.assertEqual(data["key_count"], count)
                self.assertEqual(data["combinations"], combinations)
                self.assertAlmostEqual(data["entropy_bits"], bits, places=2)

    def test_security_stats_require_key_fields(self):
        for payload in [{}, {"keys": ["1", "2"]}]:
            with self.subTest(payload=payload):
                status, data = self.post(json.dumps(payload), path="/api/security/stats")
                self.assertEqual(status, 400)
                self.assertTrue(data["error"])

    def test_security_demo_returns_sample_and_measurement(self):
        status, data = self.post(None, path="/api/security/demo")
        self.assertEqual(status, 200)
        self.assertEqual(data["plaintext"], "HELLO")
        self.assertEqual(data["ciphertext"], "KLXOV")
        self.assertEqual(data["keys"], [3, 7, 12])
        self.assertEqual(data["attempts"], 1_412)
        self.assertGreater(data["seconds"], 0)
