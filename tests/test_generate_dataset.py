import csv
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import generate_dataset


class DatasetGeneratorTests(unittest.TestCase):
    def test_generates_balanced_1400_row_synthetic_dataset(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "emails.csv"
            with patch.object(generate_dataset, "OUT_PATH", output):
                generate_dataset.main()

            with output.open(newline="", encoding="utf-8") as csv_file:
                rows = list(csv.DictReader(csv_file))

        self.assertEqual(len(rows), 1400)
        self.assertEqual(Counter(row["label"] for row in rows), {"0": 700, "1": 700})
        self.assertEqual(set(rows[0]), {
            "sender", "reply_to", "return_path", "subject", "body", "spf", "dkim", "label"
        })


if __name__ == "__main__":
    unittest.main()
