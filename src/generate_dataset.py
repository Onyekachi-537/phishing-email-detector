"""Generate a labeled synthetic dataset of phishing and legitimate emails.

Output: ../data/emails.csv  (700 phishing + 700 legitimate)
Paths are resolved relative to this file so it runs from any directory.
"""
import csv
import random
from pathlib import Path

random.seed(42)

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "data" / "emails.csv"

N_EACH = 700

FIRST = ["Alex", "Maria", "James", "Priya", "Chen", "Tunde", "Sara", "Omar",
         "Linda", "David", "Amaka", "Kofi", "Elena", "Raj", "Grace"]
LAST = ["Smith", "Johnson", "Okafor", "Patel", "Garcia", "Nguyen", "Brown",
        "Adeyemi", "Miller", "Lee", "Davis", "Khan"]

BRANDS = [
    ("PayPal", "paypal.com"), ("Coinbase", "coinbase.com"),
    ("Wells Fargo", "wellsfargo.com"), ("Chase", "chase.com"),
    ("Bank of America", "bankofamerica.com"), ("Amazon", "amazon.com"),
    ("Apple", "apple.com"), ("Microsoft", "microsoft.com"),
    ("Netflix", "netflix.com"), ("DHL", "dhl.com"),
]
FREE_MAIL = ["gmail.com", "yahoo.com", "outlook.com", "mail.com", "e-mail.de"]
SHADY_TLDS = ["xyz", "top", "info", "click", "online", "site"]

# ------------------------------------------------------------------ phishing
PH_SUBJECTS = [
    "Urgent: your {b} account has been suspended",
    "Action required: verify your {b} account",
    "{b} security alert - unusual sign-in detected",
    "Final notice: confirm your {b} details",
    "Your {b} payment failed - update now",
    "Your {b} account will be closed within 24 hours",
    "Renewal Completed | ${amt} | Ref: {ref}",
    "{b}: unlock your account immediately",
]
PH_OPENERS = [
    "Dear customer,", "Dear user,", "Dear valued member,",
    "Dear account holder,", "Attention,", "",
]
PH_BODIES = [
    "We detected unusual activity on your {b} account. Your account has been "
    "suspended. Please verify your password and confirm your account number "
    "immediately to restore access. Failure to act within 24 hours will result "
    "in permanent closure.",
    "A payment of ${amt} was flagged for review. To unlock your account, click "
    "here and confirm your card number and security code. This is a final "
    "reminder - act now or you risk losing access.",
    "Your {b} login expires today. Update your password right away using the "
    "secure link below. Immediate attention is required!",
    "We could not verify your billing information. Sign in and re-enter your "
    "details promptly to avoid suspension. This is your last warning.",
    "This email is to inform you that a deposit has been flagged. Please visit "
    "our website and validate your identity. Action required to restore full "
    "functionality.",
]
PH_LINKS = [
    "http://{b_l}-secure-login.{tld}/verify?id={ref}",
    "http://{ip}/{b_l}/signin",
    "http://account-{b_l}.{tld}/update",
    "https://bit.ly/{ref}",
]


def rand_ref():
    return "".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", k=10))


def rand_name():
    return f"{random.choice(FIRST)} {random.choice(LAST)}"


def make_phishing():
    b, dom = random.choice(BRANDS)
    b_l = b.lower().replace(" ", "")
    amt = f"{random.randint(20, 900)}.{random.randint(0, 99):02d}"
    ref = rand_ref()
    ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
    tld = random.choice(SHADY_TLDS)

    # Sender: spoofed brand display name on a non-matching domain
    if random.random() < 0.55:
        sender_dom = random.choice(FREE_MAIL)
    else:
        sender_dom = f"{b_l}-{random.choice(['support','secure','alerts'])}.{tld}"
    local = random.choice(["support", "noreply", "service", "alert",
                           "".join(random.choices("abcdefgh12345", k=8))])
    disp = f"{b} {random.choice(['Support','Security','Service','Team'])}"
    sender = f'"{disp}" <{local}@{sender_dom}>'

    subject = random.choice(PH_SUBJECTS).format(b=b, amt=amt, ref=ref)
    body = "\n".join(filter(None, [
        random.choice(PH_OPENERS),
        random.choice(PH_BODIES).format(b=b, amt=amt),
        random.choice(PH_LINKS).format(b_l=b_l, tld=tld, ref=ref, ip=ip),
        "Thank you for your immediate attention." if random.random() < .5 else "",
    ]))
    if random.random() < 0.3:
        body = body.upper() if random.random() < 0.2 else body + " URGENT!!!"

    spf = "fail" if random.random() < 0.7 else "pass"
    dkim = "fail" if random.random() < 0.65 else "pass"
    reply_to = (f"help@{random.choice(FREE_MAIL)}"
                if random.random() < 0.4 else "")
    return_path = (f"bounce@{random.choice(FREE_MAIL)}"
                   if random.random() < 0.4 else "")
    return dict(sender=sender, reply_to=reply_to, return_path=return_path,
                subject=subject, body=body, spf=spf, dkim=dkim, label=1)


# ---------------------------------------------------------------- legitimate
LG_SUBJECTS = [
    "Meeting notes from Tuesday", "Lunch on Friday?", "Q3 report draft attached",
    "Re: project timeline", "Your order {ref} has shipped",
    "Receipt for your purchase", "Team offsite - agenda", "Quick question",
    "Welcome to the team!", "Invoice {ref} for November",
    "Photos from the weekend", "Reminder: dentist appointment on Thursday",
    "Newsletter: December highlights", "Code review request",
]
LG_BODIES = [
    "Hi {n},\n\nThanks for the update. I reviewed the draft and left a few "
    "comments in the shared document. Let's discuss on Thursday if that works "
    "for you.\n\nBest,\n{me}",
    "Hey {n},\n\nAre you free for lunch on Friday? There's a new place near the "
    "office I've been wanting to try. Let me know what time suits you.\n\n{me}",
    "Hi {n},\n\nAttached are the notes from our meeting. Action items are "
    "listed at the bottom. Please let me know if I missed anything.\n\nThanks,\n{me}",
    "Hello {n},\n\nYour order {ref} has shipped and should arrive in 3-5 "
    "business days. You can track the package from your account page.\n\n"
    "Regards,\nCustomer Care",
    "Hi {n},\n\nJust a reminder about the team offsite next month. The agenda "
    "is in the shared folder and I'd love your feedback before we finalize it.\n\n{me}",
    "Dear {n},\n\nPlease find the invoice {ref} attached. Payment is due within "
    "30 days, as agreed in our contract. Thank you for your business.\n\n{me}",
    "Hi {n},\n\nCould you take a look at my pull request when you get a chance? "
    "It touches the billing module, so a second pair of eyes would help. "
    "Thanks!\n\n{me}",
]
LG_DOMAINS = ["company.com", "acme.org", "university.edu", "startup.io",
              "gmail.com", "outlook.com", "yahoo.com", "agency.gov"]


def make_legit():
    me, n = rand_name(), random.choice(FIRST)
    ref = rand_ref()
    dom = random.choice(LG_DOMAINS)
    local = f"{me.split()[0].lower()}.{me.split()[1].lower()}"

    # Some legit mail is genuinely from a brand's own domain
    if random.random() < 0.15:
        b, bdom = random.choice(BRANDS)
        sender = f'"{b} Orders" <orders@{bdom}>'
        subject = f"Your order {ref} has shipped"
    else:
        sender = f'"{me}" <{local}@{dom}>'
        subject = random.choice(LG_SUBJECTS).format(ref=ref)

    body = random.choice(LG_BODIES).format(n=n, me=me.split()[0], ref=ref)
    if random.random() < 0.15:
        body += "\n\nhttps://docs.company.com/shared/" + rand_ref().lower()

    spf = "pass" if random.random() < 0.96 else "fail"
    dkim = "pass" if random.random() < 0.96 else "fail"
    return dict(sender=sender, reply_to="", return_path="",
                subject=subject, body=body, spf=spf, dkim=dkim, label=0)


def main():
    rows = [make_phishing() for _ in range(N_EACH)]
    rows += [make_legit() for _ in range(N_EACH)]
    random.shuffle(rows)

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    fields = ["sender", "reply_to", "return_path", "subject", "body",
              "spf", "dkim", "label"]
    with open(OUT_PATH, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {len(rows)} emails ({N_EACH} legit, {N_EACH} phishing) "
          f"to {OUT_PATH}")


if __name__ == "__main__":
    main()
