"""Classify a single email as PHISHING or LEGITIMATE and explain why.

Example:
  python detect.py --from "PayPal Service <x@gmail.com>" \
                   --subject "Account suspended" --body "Act now ..."
"""
import argparse
from pathlib import Path

import joblib
import pandas as pd

from features import build_frame, extract

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "phishing_model.joblib"
THRESHOLD = 0.5


def explain(f: dict) -> list:
    reasons = []
    if f["urgency_word_count"]:
        reasons.append(f"contains {f['urgency_word_count']} urgency/pressure "
                       "phrase(s) (e.g. 'act now', 'suspended')")
    if f["credential_request_count"]:
        reasons.append(f"contains {f['credential_request_count']} "
                       "credential/verification request phrase(s)")
    if f["brand_display_domain_mismatch"]:
        reasons.append("display name suggests a brand that doesn't match "
                       "the sending domain")
    if f["spf_fail"]:
        reasons.append("SPF check failed")
    if f["dkim_fail"]:
        reasons.append("DKIM check failed")
    if f["reply_to_mismatch"]:
        reasons.append("Reply-To domain differs from sender domain")
    if f["return_path_mismatch"]:
        reasons.append("Return-Path domain differs from sender domain")
    if f["has_generic_greeting"]:
        reasons.append("uses a generic greeting ('Dear customer')")
    if f["num_ip_urls"]:
        reasons.append("links point to raw IP addresses")
    return reasons


def main():
    ap = argparse.ArgumentParser(description="Phishing email detector")
    ap.add_argument("--from", dest="sender", default="")
    ap.add_argument("--subject", default="")
    ap.add_argument("--body", default="")
    ap.add_argument("--reply-to", default="")
    ap.add_argument("--return-path", default="")
    ap.add_argument("--spf", default="pass", help="pass|fail")
    ap.add_argument("--dkim", default="pass", help="pass|fail")
    a = ap.parse_args()

    email = dict(sender=a.sender, subject=a.subject, body=a.body,
                 reply_to=a.reply_to, return_path=a.return_path,
                 spf=a.spf, dkim=a.dkim)
    model = joblib.load(MODEL_PATH)
    X = build_frame(pd.DataFrame([email]))
    p = float(model.predict_proba(X)[0, 1])

    print(f"\nVerdict: {'PHISHING' if p >= THRESHOLD else 'LEGITIMATE'}")
    print(f"Phishing probability: {p * 100:.1f}%")
    reasons = explain(extract(email))
    if reasons:
        print("\nContributing signals:")
        for r in reasons:
            print(f"  - {r}")


if __name__ == "__main__":
    main()
