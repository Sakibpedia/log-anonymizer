import unittest

from log_anonymizer import findings, redact


class AnonymizerTests(unittest.TestCase):
    def test_redacts_common_secrets(self):
        text = "key=sk-abcdefghijklmnopqrstuvwxyz user=a@example.com ip=192.168.1.10"
        result = redact(text)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz", result)
        self.assertNotIn("a@example.com", result)
        self.assertNotIn("192.168.1.10", result)
        self.assertIn("[KEY_REDACTED]", result)

    def test_findings_without_values(self):
        self.assertEqual(findings("ghp_abcdefghijklmnopqrst"), ["KEY"])
        self.assertEqual(findings("nothing here"), [])

    def test_bangladeshi_phone(self):
        self.assertIn("[PHONE_REDACTED]", redact("call 01712345678 now"))

    def test_plain_text_unchanged(self):
        self.assertEqual(redact("request completed in 0.2s"), "request completed in 0.2s")


if __name__ == "__main__":
    unittest.main()
