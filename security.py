"""Password scoring, generation and optional breach lookup."""
import hashlib
import re
import secrets
import string
from urllib.request import Request, urlopen

from zxcvbn import zxcvbn

MAX_LENGTH = 128
SYMBOLS = "!@#$%^&*()-_=+"
GROUPS = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS)
LEVELS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")


def evaluate_password(password):
    if len(password) > MAX_LENGTH:
        raise ValueError("Use at most 128 characters for strength estimation.")

    criteria = {
        "length": len(password) >= 15,
        "lower": bool(re.search(r"[a-z]", password)),
        "upper": bool(re.search(r"[A-Z]", password)),
        "digit": bool(re.search(r"\d", password)),
        "special": any(not c.isalnum() and not c.isspace() for c in password),
    }
    if not password:
        return {"score": 0, "level": LEVELS[0], "criteria": criteria,
                "feedback": "Enter a password to get started."}

    result = zxcvbn(password, max_length=MAX_LENGTH)
    score = result["score"]
    advice = result["feedback"]
    feedback = " ".join([advice["warning"]] + advice["suggestions"]).strip()
    if not feedback:
        feedback = "Prefer a unique password for every account. Use a password manager."
    return {"score": score, "level": LEVELS[score], "criteria": criteria,
            "feedback": feedback}


def generate_password(length=20):
    if not isinstance(length, int) or not 12 <= length <= 128:
        raise ValueError("Password length must be between 12 and 128.")
    alphabet = "".join(GROUPS)
    # Rejection sampling keeps the choice uniform among valid passwords.
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in GROUPS):
            return password


def split_password_hash(password):
    # SHA-1 is required by the HIBP range API; it is not for storing passwords.
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def find_breach_count(response, suffix):
    count = 0
    if not response.strip():
        raise ValueError("Empty breach response")
    for line in response.splitlines():
        if not line.strip():
            continue
        candidate, separator, amount = line.strip().partition(":")
        if not separator or not re.fullmatch(r"[0-9A-Fa-f]{35}", candidate) or not re.fullmatch(r"[0-9]+", amount):
            raise ValueError("Invalid breach response")
        if candidate.upper() == suffix:
            count = int(amount)
    return count


def lookup_breach(prefix, suffix, timeout=8):
    if not re.fullmatch(r"[0-9A-F]{5}", prefix) or not re.fullmatch(r"[0-9A-F]{35}", suffix):
        raise ValueError("Invalid hash")
    request = Request(
        "https://api.pwnedpasswords.com/range/" + prefix,
        headers={"User-Agent": "PasswordChecker/2.0", "Add-Padding": "true"},
    )
    with urlopen(request, timeout=timeout) as response:
        data = response.read(200001)
    if len(data) > 200000:
        raise ValueError("Unexpected breach response size")
    return find_breach_count(data.decode("ascii"), suffix)
