"""Shared feature extraction for the phishing email detector."""
import re
import unicodedata
from email.utils import parseaddr
from urllib.parse import urlparse

import pandas as pd

# ---------------------------------------------------------------- normalization
# Zero-width / invisible characters used to break up keywords.
_INVISIBLE = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e"), None
)
# Small lookalike (homoglyph) map: Cyrillic/Greek -> Latin.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k",
    "ο": "o", "ν": "v", "α": "a", "ε": "e", "ρ": "p", "τ": "t", "ι": "i",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X",
})


def normalize_text(text: str) -> str:
    """Defeat Unicode obfuscation: NFKC, strip invisible chars, map homoglyphs."""
    if not isinstance(text, str):
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(_INVISIBLE)
    text = text.translate(_CONFUSABLES)
    return text


# ---------------------------------------------------------------- vocabularies
URGENCY_PHRASES = [
    "act now", "immediately", "urgent", "suspended", "final reminder",
    "final notice", "within 24 hours", "right away", "promptly",
    "failure to", "risk losing", "limited time", "expires", "last warning",
    "action required", "immediate attention", "restricted", "flagged",
]
CREDENTIAL_PHRASES = [
    "verify your", "confirm your", "update your", "log in", "login",
    "sign in", "password", "ssn", "social security", "account number",
    "card number", "pin", "security code", "click here", "unlock your",
    "restore access", "validate your", "re-enter",
]
GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear client", "dear member",
    "dear account holder", "dear valued", "dear sir", "dear madam",
    "dear email owner",
]
# brand keyword -> legitimate domains
BRANDS = {
    "paypal": ["paypal.com"],
    "coinbase": ["coinbase.com"],
    "wells fargo": ["wellsfargo.com"],
    "chase": ["chase.com"],
    "bank of america": ["bankofamerica.com"],
    "amazon": ["amazon.com"],
    "apple": ["apple.com"],
    "microsoft": ["microsoft.com", "outlook.com"],
    "netflix": ["netflix.com"],
    "google": ["google.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
}

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
IP_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

NUMERIC_FEATURES = [
    "urgency_word_count", "credential_request_count", "num_words",
    "dkim_fail", "spf_fail", "brand_display_domain_mismatch",
    "return_path_mismatch", "has_generic_greeting", "reply_to_mismatch",
    "exclamation_count", "num_urls", "num_unique_url_domains",
    "all_caps_word_count", "subject_len", "num_ip_urls",
]


def _domain(addr: str) -> str:
    addr = parseaddr(addr or "")[1].lower()
    return addr.split("@")[-1] if "@" in addr else ""


def _same_org(d1: str, d2: str) -> bool:
    if not d1 or not d2:
        return True
    last2 = lambda d: ".".join(d.split(".")[-2:])
    return last2(d1) == last2(d2)


def _count_phrases(text: str, phrases) -> int:
    return sum(text.count(p) for p in phrases)


def extract(email: dict) -> dict:
    """email keys: from, subject, body, reply_to, return_path, spf, dkim."""
    from_hdr = normalize_text(email.get("from") or email.get("sender", ""))
    subject = normalize_text(email.get("subject", ""))
    body = normalize_text(email.get("body", ""))
    low = f"{subject} {body}".lower()

    display = parseaddr(from_hdr)[0].lower()
    from_dom = _domain(from_hdr)
    reply_dom = _domain(email.get("reply_to", "") or "")
    ret_dom = _domain(email.get("return_path", "") or "")

    mismatch = 0
    for brand, doms in BRANDS.items():
        if brand in display and not any(from_dom.endswith(d) for d in doms):
            mismatch = 1
            break

    urls = URL_RE.findall(body)
    hosts = []
    for u in urls:
        try:
            hosts.append((urlparse(u).hostname or "").lower())
        except ValueError:
            pass
    words = body.split()

    return {
        "urgency_word_count": _count_phrases(low, URGENCY_PHRASES),
        "credential_request_count": _count_phrases(low, CREDENTIAL_PHRASES),
        "num_words": len(words),
        "dkim_fail": int(str(email.get("dkim", "pass")).lower() != "pass"),
        "spf_fail": int(str(email.get("spf", "pass")).lower() != "pass"),
        "brand_display_domain_mismatch": mismatch,
        "return_path_mismatch": int(not _same_org(from_dom, ret_dom)),
        "has_generic_greeting": int(any(g in low for g in GENERIC_GREETINGS)),
        "reply_to_mismatch": int(not _same_org(from_dom, reply_dom)),
        "exclamation_count": low.count("!"),
        "num_urls": len(urls),
        "num_unique_url_domains": len(set(hosts)),
        "all_caps_word_count": sum(
            1 for w in words if len(w) > 2 and w.isalpha() and w.isupper()
        ),
        "subject_len": len(subject),
        "num_ip_urls": sum(1 for h in hosts if IP_HOST_RE.match(h)),
    }


def build_frame(df: pd.DataFrame) -> pd.DataFrame:
    """Turn a raw emails DataFrame into model input (text + numeric columns)."""
    rows = [extract(r) for r in df.to_dict("records")]
    out = pd.DataFrame(rows, columns=NUMERIC_FEATURES)
    out["text"] = [
        normalize_text(f"{s} {b}")
        for s, b in zip(df["subject"].fillna(""), df["body"].fillna(""))
    ]
    return out
