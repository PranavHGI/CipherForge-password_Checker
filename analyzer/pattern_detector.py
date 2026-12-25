"""Predictable pattern detection with low false-positive rates for passphrases.

Detects:
- Repeated single characters (e.g., 'aaaa', '111111')
- Repeated substrings/chunks (e.g., 'abcabc', '123123')
- Sequential ascending/descending characters (e.g., '1234', 'abcd', '9876')
- Horizontal, vertical, and diagonal QWERTY/AZERTY keyboard walks (incl. reverse)
- Common years and date-like numeric strings (e.g., '1999', '2025', '01012000')
- Trailing simple number/symbol suffixes on words (e.g., 'rahul@123', 'Pass!1')
- Personal-context tokens (optional user-supplied name, email, username, birth year)
"""

from __future__ import annotations

import re
from typing import Any

# Common keyboard rows/columns used to spot spatial walks (checked forward & reverse)
KEYBOARD_SEQUENCES = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "azertyuiop",
    "qwertzuiop",
    "1234567890",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm",
    "qazwsxedcrfvtgbyhnujmikolp",
    "!@#$%^&*()",
)

# Common weak base stems caught even with leetspeak/suffixes
COMMON_BASE_WORDS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "admin",
        "administrator",
        "welcome",
        "qwerty",
        "letmein",
        "master",
        "dragon",
        "monkey",
        "shadow",
        "sunshine",
        "football",
        "baseball",
        "cricket",
        "princess",
        "superman",
        "batman",
        "iloveyou",
        "secret",
        "login",
        "guest",
        "root",
        "user",
        "test",
        "testing",
        "default",
        "changeme",
        "hello",
        "india",
        "mumbai",
        "delhi",
        "london",
        "paris",
        "summer",
        "winter",
        "spring",
        "autumn",
        "dragon",
        "matrix",
        "ninja",
        "hacker",
        "google",
        "apple",
    }
)

LEET_MAP = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "8": "b",
        "(": "c",
        "3": "e",
        "6": "g",
        "9": "g",
        "#": "h",
        "!": "i",
        "1": "i",
        "|": "l",
        "0": "o",
        "$": "s",
        "5": "s",
        "+": "t",
        "7": "t",
        "2": "z",
    }
)

RE_REPEATED_CHAR = re.compile(r"(.)\1{2,}")
RE_REPEATED_CHUNK = re.compile(r"(.{2,8})\1+")
RE_YEAR_OR_DATE = re.compile(r"(?:19[5-9]\d|20[0-3]\d)")
RE_DATE_NUMERIC = re.compile(r"(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19\d\d|20\d\d)?")
RE_WORD_SUFFIX = re.compile(r"^[A-Za-z]{3,14}[@!#$%^&*._-]?[0-9]{1,5}[!@#$%^&*]?$")
RE_ONLY_DIGITS = re.compile(r"^\d+$")
RE_ALPHA_SEQ = re.compile(r"[a-zA-Z]+")


def normalize_leetspeak(text: str) -> str:
    """Convert common character substitutions back to letters for mutation checks."""
    return text.lower().translate(LEET_MAP)


def _find_sequences(text: str, min_len: int = 4) -> list[str]:
    """Return ascending/descending ASCII letter or digit runs of length >= min_len."""
    found: set[str] = set()
    lower = text.lower()
    n = len(lower)
    i = 0
    while i < n:
        if not lower[i].isalnum():
            i += 1
            continue
        # Ascending run
        j = i
        while j + 1 < n and lower[j + 1].isalnum():
            if ord(lower[j + 1]) - ord(lower[j]) == 1 and lower[j].isdigit() == lower[j + 1].isdigit():
                j += 1
            else:
                break
        if j - i + 1 >= min_len:
            found.add(lower[i : j + 1])
            i = j + 1
            continue
        # Descending run
        j = i
        while j + 1 < n and lower[j + 1].isalnum():
            if ord(lower[j]) - ord(lower[j + 1]) == 1 and lower[j].isdigit() == lower[j + 1].isdigit():
                j += 1
            else:
                break
        if j - i + 1 >= min_len:
            found.add(lower[i : j + 1])
            i = j + 1
            continue
        i += 1
    return sorted(found)


def _find_keyboard_walks(text: str, min_len: int = 4) -> list[str]:
    """Detect spatial walks across standard keyboard rows and columns."""
    lower = text.lower()
    found: set[str] = set()
    for seq in KEYBOARD_SEQUENCES:
        rev = seq[::-1]
        for candidate in (seq, rev):
            for start in range(len(candidate) - min_len + 1):
                chunk = candidate[start : start + min_len]
                if chunk in lower:
                    found.add(chunk)
    return sorted(found)


def detect_patterns(
    password: str,
    personal_info: list[str] | None = None,
) -> dict[str, Any]:
    """Inspect a password and return structured pattern findings.

    Avoids overly penalizing a harmless short substring inside a long,
    high-entropy passphrase by tagging severity per finding.
    """
    issues: list[dict[str, Any]] = []
    if not password:
        return {"issues": issues, "has_pattern": False, "penalty_bits": 0.0}

    length = len(password)
    lower = password.lower()
    leet = normalize_leetspeak(password)
    is_long_passphrase = length >= 18 and (
        " " in password or len(re.findall(r"[-_./]", password)) >= 2
    )

    penalty_bits = 0.0

    # 1. Repeated single characters (e.g. 'aaaa', '1111')
    rep_chars = [m.group(0) for m in RE_REPEATED_CHAR.finditer(password)]
    if rep_chars:
        deduct = sum((len(r) - 1) * 3.0 for r in rep_chars)
        issues.append(
            {
                "code": "repeated_chars",
                "label": "Repeated characters",
                "severity": "medium" if is_long_passphrase else "high",
                "detail": f"Contains repeated sequence(s): {', '.join(sorted(set(rep_chars))[:3])}",
            }
        )
        penalty_bits += deduct

    # 2. Repeated substrings (e.g. 'abcabc', '123123')
    rep_chunks = [m.group(0) for m in RE_REPEATED_CHUNK.finditer(password)]
    if rep_chunks and not all(len(set(c)) == 1 for c in rep_chunks):
        deduct = sum(len(c) * 1.8 for c in rep_chunks)
        issues.append(
            {
                "code": "repeated_pattern",
                "label": "Repeated chunk",
                "severity": "high",
                "detail": "Repeating word or character block reduces effective unpredictability.",
            }
        )
        penalty_bits += deduct

    # 3. Sequential runs (e.g. '1234', 'abcd', '9876')
    sequences = _find_sequences(password, min_len=4)
    if sequences:
        severity = "low" if is_long_passphrase and len(sequences[0]) < 5 else "high"
        issues.append(
            {
                "code": "sequential_pattern",
                "label": "Sequential characters",
                "severity": severity,
                "detail": f"Predictable ascending/descending sequence detected ({', '.join(sequences[:3])}).",
            }
        )
        penalty_bits += sum(len(s) * (1.2 if is_long_passphrase else 3.2) for s in sequences)

    # 4. Keyboard walks (e.g. 'qwerty', 'asdf', '1qaz')
    walks = _find_keyboard_walks(password, min_len=4)
    if walks:
        issues.append(
            {
                "code": "keyboard_walk",
                "label": "Keyboard walk",
                "severity": "medium" if is_long_passphrase else "high",
                "detail": f"Adjacent keyboard pattern detected ({', '.join(walks[:3])}).",
            }
        )
        penalty_bits += sum(len(w) * (1.5 if is_long_passphrase else 3.5) for w in walks)

    # 5. Leetspeak-mutated common words (e.g. 'P@ssw0rd!', 'Adm1n@123')
    alpha_leet = re.sub(r"[^a-z]+", "", leet)
    matched_words = [
        word for word in COMMON_BASE_WORDS if len(word) >= 4 and word in alpha_leet
    ]
    if matched_words:
        # Avoid flagging 'pass' inside a random 22-char passphrase
        strong_hits = [w for w in matched_words if len(w) >= 5 or w in lower]
        if strong_hits and not (is_long_passphrase and len(strong_hits[0]) < 6):
            issues.append(
                {
                    "code": "leetspeak_word",
                    "label": "Predictable / mutated dictionary word",
                    "severity": "high" if length < 16 else "medium",
                    "detail": (
                        "Contains a commonly targeted word even after checking "
                        "l33tspeak substitutions (e.g., @→a, 0→o, 1→i, $→s)."
                    ),
                }
            )
            penalty_bits += max(len(w) for w in strong_hits) * (
                1.6 if is_long_passphrase else 3.8
            )

    # 6. Numeric-only password
    if RE_ONLY_DIGITS.match(password):
        issues.append(
            {
                "code": "numeric_only",
                "label": "Numbers only",
                "severity": "high",
                "detail": "Digits-only passwords have a tiny keyspace and fall quickly to brute force.",
            }
        )
        penalty_bits += 10.0

    # 7. Years / dates
    years = RE_YEAR_OR_DATE.findall(password)
    if years:
        issues.append(
            {
                "code": "year_pattern",
                "label": "Contains calendar year",
                "severity": "low" if is_long_passphrase else "medium",
                "detail": "Common years (1950–2039) are heavily prioritized by cracking dictionaries.",
            }
        )
        penalty_bits += 2.5 if is_long_passphrase else 7.5
    elif len(password) <= 12 and RE_DATE_NUMERIC.fullmatch(password):
        issues.append(
            {
                "code": "date_pattern",
                "label": "Date-like format",
                "severity": "high",
                "detail": "Matches a predictable birthday or calendar date pattern.",
            }
        )
        penalty_bits += 12.0

    # 8. Classic Name/Word + @ + 123 suffix pattern
    if RE_WORD_SUFFIX.match(password):
        issues.append(
            {
                "code": "predictable_suffix",
                "label": "Word + predictable suffix",
                "severity": "high",
                "detail": "Combining a capitalized word with a symbol and short digits (e.g., Name@123) is easily guessed by rule-based attacks.",
            }
        )
        penalty_bits += 11.0

    # 9. Personal context tokens (name, email prefix, username, birth year)
    if personal_info:
        clean_tokens = []
        for item in personal_info:
            if not item:
                continue
            for token in re.split(r"[\s@._\-+,]+", item.strip().lower()):
                if len(token) >= 3:
                    clean_tokens.append(token)
        personal_hits = [
            tok for tok in set(clean_tokens) if tok in lower or tok in leet
        ]
        if personal_hits:
            issues.append(
                {
                    "code": "personal_info",
                    "label": "Contains personal information",
                    "severity": "high",
                    "detail": "Password includes part of your provided name, email, username, or year. Attackers test these first.",
                }
            )
            penalty_bits += 18.0

    return {
        "issues": issues,
        "has_pattern": len(issues) > 0,
        "penalty_bits": round(penalty_bits, 2),
        "sequences": sequences,
        "keyboard_walks": walks,
        "repeated_chars": rep_chars,
        "matched_common_words": matched_words[:5],
    }
