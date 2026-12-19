import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from features import extract, normalize_text


ROOT = Path(__file__).resolve().parents[1]


class FeatureTests(unittest.TestCase):
    def test_normalize_text_removes_invisible_characters_and_maps_homoglyphs(self):
        self.assertEqual(normalize_text("раypal\u200b"), "paypal")

    def test_extract_detects_brand_domain_mismatch_and_pressure_phrases(self):
        features = extract({
            "from": '"PayPal Support" <alerts@example.invalid>',
            "subject": "Urgent account notice",
            "body": "Act now to verify your password.",
            "spf": "fail",
            "dkim": "pass",
        })

        self.assertEqual(features["brand_display_domain_mismatch"], 1)
        self.assertGreater(features["urgency_word_count"], 0)
        self.assertGreater(features["credential_request_count"], 0)
        self.assertEqual(features["spf_fail"], 1)
        self.assertEqual(features["dkim_fail"], 0)

    def test_extract_normalizes_obfuscated_content_before_signals(self):
        features = extract({
            "from": '"Service" <sender@example.invalid>',
            "subject": "раypal\u200b account",
            "body": "Verify\u200b your password.",
        })

        self.assertGreater(features["credential_request_count"], 0)

    def test_redacted_examples_include_four_recorded_cases_without_contact_details(self):
        examples_document = json.loads(
            (ROOT / "examples" / "redacted_emails.json").read_text(encoding="utf-8")
        )
        examples = examples_document["emails"]

        self.assertEqual(len(examples), 4)
        self.assertIn("recorded probabilities are from the original unredacted tests",
                      examples_document["note"])
        self.assertEqual(
            [example["source_status"] for example in examples],
            [
                "paraphrase",
                "paraphrase",
                "transcribed with identifying details redacted",
                "transcribed with identifying details redacted",
            ],
        )
        serialized = json.dumps(examples_document)
        self.assertNotIn("@yahoo.com", serialized)
        self.assertNotIn("828-", serialized)
        self.assertNotIn("TXN-", serialized)
        self.assertNotIn("REF-", serialized)
        self.assertIn("[REDACTED", serialized)
        for example in examples:
            with self.subTest(case=example["case"]):
                self.assertIn("@", example["sender"])
                self.assertIn("recorded_verdict", example)
                self.assertIn("recorded_phishing_probability", example)


if __name__ == "__main__":
    unittest.main()
