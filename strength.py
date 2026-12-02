"""
strength.py — local password strength analysis and secure generation.

Nothing here talks to the network: analysis happens in this process only.

Password security score (0-100)
-------------------------------
  A. Length            : min(40, max(0, length - 4) * 3)    -> 18+ chars = 40
  B. Character variety : +10 for each class present         -> max 40
                         (lowercase, uppercase, digits, symbols)
  C. Entropy bonus     : clamp((entropy_bits - 30) / 2.5, 0, 20) -> 80+ bits = 20
                         entropy_bits = length * log2(pool size)
                         pool = 26 lower + 26 upper + 10 digits + 33 symbols (those present)
  Penalties
  D. 3+ identical characters in a row      : -10
  E. Keyboard / alphabet / number sequence  : -10  (abc, 123, qwerty, ...)
  F. Only one character class              : -10
  G. Contains a year (19xx / 20xx)         : -10
  Caps
  H. Length < 8                            : score capped at 30
  I. Found in the common-password list     : score capped at 10

  Final score is clamped to 0..100 and labelled:
      0-39 Weak     40-69 Moderate     70-100 Strong
  (The same thresholds are used by the SQL CASE expression in
   database/schema.sql -> view v_credential_overview.)
"""
import math
import re
import secrets
import string

WEAK_MAX = 39
MODERATE_MAX = 69
MIN_RECOMMENDED_LENGTH = 8

COMMON_PASSWORDS = {
    "123456", "123456789", "12345678", "12345", "1234567", "1234567890",
    "password", "password1", "password123", "passw0rd", "qwerty", "qwerty123",
    "qwertyuiop", "abc123", "111111", "000000", "123123", "1q2w3e4r",
    "iloveyou", "admin", "admin123", "welcome", "welcome1", "letmein",
    "monkey", "dragon", "football", "baseball", "sunshine", "princess",
    "master", "shadow", "superman", "trustno1", "login", "starwars",
    "654321", "666666", "121212", "zaq12wsx", "asdfghjkl", "michael",
    "charlie", "batman", "hello123", "freedom", "whatever", "qazwsx",
    "changeme", "secret", "test123", "india123", "computer",
}

SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
]

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/~"
AMBIGUOUS = "Il1O0o"


def label_for(score: int) -> str:
    if score > MODERATE_MAX:
        return "Strong"
    if score > WEAK_MAX:
        return "Moderate"
    return "Weak"


def _has_sequence(pw: str, run: int = 3) -> bool:
    low = pw.lower()
    for seq in SEQUENCES:
        for i in range(len(seq) - run + 1):
            chunk = seq[i:i + run]
            if chunk in low or chunk[::-1] in low:
                return True
    return False


def analyze(password: str) -> dict:
    length = len(password)
    classes = {
        "lowercase": any(c.islower() for c in password),
        "uppercase": any(c.isupper() for c in password),
        "digits": any(c.isdigit() for c in password),
        "symbols": any(not c.isalnum() for c in password),
    }
    pool = (26 if classes["lowercase"] else 0) + (26 if classes["uppercase"] else 0) \
        + (10 if classes["digits"] else 0) + (33 if classes["symbols"] else 0)
    entropy = round(length * math.log2(pool), 1) if pool else 0.0
    variety = sum(classes.values())

    score = min(40, max(0, length - 4) * 3) + variety * 10 + max(0, min(20, (entropy - 30) / 2.5))
    issues = []

    if re.search(r"(.)\1\1", password):
        score -= 10
        issues.append("Contains 3 or more repeated characters")
    if _has_sequence(password):
        score -= 10
        issues.append("Contains a predictable sequence (abc, 123, qwerty…)")
    if re.search(r"(19|20)\d\d", password):
        score -= 10
        issues.append("Contains a year, which is easy to guess")
    if variety == 1:
        score -= 10
        issues.append("Uses only one type of character")
    if length < MIN_RECOMMENDED_LENGTH:
        score = min(score, 30)
        issues.append(f"Shorter than {MIN_RECOMMENDED_LENGTH} characters")
    if password.lower() in COMMON_PASSWORDS:
        score = min(score, 10)
        issues.append("Appears in the list of most common passwords")

    score = int(max(0, min(100, round(score))))
    for name, present in classes.items():
        if not present:
            issues.append(f"No {name}")
    return {
        "score": score,
        "label": label_for(score),
        "length": length,
        "entropy_bits": entropy,
        "character_classes": classes,
        "issues": issues,
    }


def generate_password(length: int = 20, uppercase: bool = True, lowercase: bool = True,
                      digits: bool = True, symbols: bool = True,
                      exclude_ambiguous: bool = False) -> str:
    """Cryptographically secure password using the `secrets` module.
    Guarantees at least one character from every selected class."""
    sets = []
    if lowercase:
        sets.append(string.ascii_lowercase)
    if uppercase:
        sets.append(string.ascii_uppercase)
    if digits:
        sets.append(string.digits)
    if symbols:
        sets.append(SYMBOLS)
    if not sets:
        raise ValueError("Select at least one character set")
    if exclude_ambiguous:
        sets = [''.join(c for c in s if c not in AMBIGUOUS) for s in sets]
    if length < len(sets):
        raise ValueError("Length is too short for the selected character sets")

    alphabet = ''.join(sets)
    chars = [secrets.choice(s) for s in sets]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return ''.join(chars)
