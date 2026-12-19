"""Score the sanitized real-world examples with a previously trained model."""
import argparse
import json
from pathlib import Path

import joblib
import pandas as pd

from features import build_frame

ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT / "models" / "phishing_model.joblib"
EXAMPLES_PATH = ROOT / "examples" / "redacted_emails.json"
THRESHOLD = 0.5


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--examples", type=Path, default=EXAMPLES_PATH)
    args = parser.parse_args()

    with args.examples.open(encoding="utf-8") as examples_file:
        examples_document = json.load(examples_file)
    examples = examples_document["emails"]

    model = joblib.load(MODEL_PATH)
    frame = pd.DataFrame(examples)
    probabilities = model.predict_proba(build_frame(frame))[:, 1]

    for example, probability in zip(examples, probabilities):
        verdict = "PHISHING" if probability >= THRESHOLD else "LEGITIMATE"
        recorded_verdict = example["recorded_verdict"]
        recorded_probability = example["recorded_phishing_probability"]
        print(
            f"{example['case']}: {verdict} ({probability:.1%}); "
            f"submitted run: {recorded_verdict} ({recorded_probability:.1%})"
        )


if __name__ == "__main__":
    main()
