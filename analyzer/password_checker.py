"""CipherForge hybrid password strength analyzer.

Combines:
1. NIST SP 800-63B & OWASP ASVS L2 aligned length and blocklist checks
2. L33tspeak & mutation-aware common-password matching
3. Spatial keyboard walk, sequence, repetition, year/date, and personal-info detection
4. Effective entropy (Shannon + character pool adjusted for pattern penalties)
5. Real zxcvbn guessability estimation (when installed, with safe fallback)
6. 4-tier real-world crack-time estimates
7. Multi-standard policy compliance matrix
8. CSPRNG random password and Diceware-style passphrase generators

NOTE: Raw passwords are NEVER logged, stored, or persisted.
"""

from __future__ import annotations

import hashlib
import math
import re
import secrets
import string
from collections import Counter
from pathlib import Path
from typing import Any

from analyzer.pattern_detector import detect_patterns, normalize_leetspeak
from analyzer.suggestions import generate_suggestions

try:
    from zxcvbn import zxcvbn as _zxcvbn_eval
except ImportError:  # pragma: no cover - optional fallback
    _zxcvbn_eval = None

DEFAULT_BLOCKLIST_PATH = Path(__file__).resolve().parent.parent / "data" / "common_passwords.txt"

_CACHED_BLOCKLIST_HASHES: set[str] | None = None
_CACHED_BLOCKLIST_NORM: set[str] | None = None

# Curated Diceware-inspired word list (clean, memorable, common-object words)
PASSPHRASE_WORDS = (
    "amber", "anchor", "apricot", "atlas", "badger", "bamboo", "beacon", "breeze",
    "bridge", "cactus", "canyon", "carbon", "cedar", "cipher", "citadel", "cobalt",
    "comet", "compass", "copper", "coral", "cosmos", "crater", "crimson", "crystal",
    "dagger", "delta", "desert", "dolphin", "drift", "eclipse", "ember", "emerald",
    "falcon", "feather", "ferry", "fjord", "flint", "forest", "fossil", "frost",
    "galaxy", "garden", "garnet", "geyser", "glacier", "granite", "griffin", "harbor",
    "harvest", "hazel", "horizon", "indigo", "island", "ivory", "jasper", "jigsaw",
    "jungle", "kayak", "kettle", "lantern", "laurel", "ledger", "lemon", "lichen",
    "linden", "lizard", "lotus", "lumen", "magnet", "mango", "marble", "meadow",
    "meteor", "mirror", "monarch", "mosaic", "nectar", "nebula", "nickel", "nutmeg",
    "oasis", "obsidian", "ocean", "olive", "onyx", "orchid", "origin", "osprey",
    "otter", "oxygen", "paddle", "panther", "pebble", "pelican", "pepper", "petal",
    "phoenix", "pillar", "planet", "plasma", "plover", "pocket", "polar", "prism",
    "quartz", "quiver", "radar", "rapids", "raven", "record", "redwood", "reef",
    "ribbon", "ridge", "ripple", "river", "rocket", "saffron", "salmon", "saturn",
    "scarab", "schooner", "scroll", "sequoia", "shadow", "shield", "silver", "siren",
    "skyline", "slate", "solstice", "sonar", "sparrow", "sphere", "spruce", "starling",
    "summit", "sundial", "sunset", "talisman", "tango", "tempest", "thistle", "thunder",
    "timber", "topaz", "torrent", "tundra", "tunnel", "turbine", "turtle", "umber",
    "valley", "vector", "velvet", "vertex", "vessel", "vibrant", "violet", "voyage",
    "walnut", "warden", "willow", "window", "wizard", "yarrow", "zenith", "zephyr",
)

AMBIGUOUS_CHARS = set("0O1lI|`'\"")


def load_blocklist_sets(filepath: Path | None = None) -> tuple[set[str], set[str]]:
    """Load blocklist SHA-256 hashes and normalized alpha stems from disk (cached)."""
    global _CACHED_BLOCKLIST_HASHES, _CACHED_BLOCKLIST_NORM
    if filepath is None and _CACHED_BLOCKLIST_HASHES is not None and _CACHED_BLOCKLIST_NORM is not None:
        return _CACHED_BLOCKLIST_HASHES, _CACHED_BLOCKLIST_NORM

    path = filepath or DEFAULT_BLOCKLIST_PATH
    hashes: set[str] = set()
    normalized: set[str] = set()

    if path.exists():
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            pwd = line.split("|")[0].strip().lower()
            if not pwd:
                continue
            hashes.add(hashlib.sha256(pwd.encode("utf-8")).hexdigest())
            leet = normalize_leetspeak(pwd)
            hashes.add(hashlib.sha256(leet.encode("utf-8")).hexdigest())
            alpha = re.sub(r"[^a-z0-9]", "", leet)
            if len(alpha) >= 4:
                normalized.add(alpha)

    if filepath is None:
        _CACHED_BLOCKLIST_HASHES = hashes
        _CACHED_BLOCKLIST_NORM = normalized
    return hashes, normalized


def _character_pool_size(password: str) -> int:
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() and not c.isspace() for c in password):
        pool += 32
    if any(c.isspace() for c in password):
        pool += 1
    if any(ord(c) > 127 for c in password):
        pool += 64  # conservative bonus for non-ASCII Unicode diversity
    return max(pool, 1)


def shannon_entropy_bits(password: str) -> float:
    """Calculate total Shannon entropy in bits across characters."""
    if not password:
        return 0.0
    counts = Counter(password)
    n = len(password)
    per_char = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return per_char * n


def format_duration(seconds: float) -> str:
    """Format crack time estimates in human-readable units."""
    if seconds < 0.001:
        return "Instant (< 1 ms)"
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.1f} sec"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} min"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} hrs"
    days = hours / 24
    if days < 365.25:
        return f"{days:.0f} days"
    years = days / 365.25
    if years < 1_000:
        return f"{years:.0f} years"
    if years < 1_000_000:
        return f"{years / 1_000:.1f}k years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f}M years"
    if years < 1_000_000_000_000:
        return f"{years / 1_000_000_000:.1f}B years"
    return "Centuries+"


def estimate_crack_times(guesses: float) -> list[dict[str, str]]:
    """Estimate crack times across four realistic attacker threat models."""
    guesses = max(guesses, 1.0)
    tiers = (
        ("Online (throttled)", "100 / hour", guesses / (100 / 3600)),
        ("Online (unthrottled)", "10 / sec", guesses / 10),
        ("Offline (slow hash: Argon2/bcrypt)", "10k / sec", guesses / 1e4),
        ("Offline (fast hash: MD5/SHA-1 GPU)", "100B / sec", guesses / 1e11),
    )
    return [
        {"scenario": label, "rate": rate, "time": format_duration(secs)}
        for label, rate, secs in tiers
    ]


def evaluate_policies(
    length: int,
    has_upper: bool,
    has_lower: bool,
    has_digit: bool,
    has_symbol: bool,
    is_common: bool,
    effective_entropy: float,
) -> list[dict[str, Any]]:
    """Evaluate password against major real-world security standards."""
    return [
        {
            "standard": "NIST SP 800-63B",
            "passed": length >= 8 and not is_common,
            "recommended": length >= 15 and not is_common,
            "note": "Requires ≥8 chars & blocklist check; ≥15 recommended; no forced symbols.",
        },
        {
            "standard": "OWASP ASVS L2",
            "passed": length >= 12 and not is_common and effective_entropy >= 45,
            "recommended": length >= 16 and not is_common and effective_entropy >= 60,
            "note": "Requires ≥12 chars, breach/common blocklist, strong unpredictability.",
        },
        {
            "standard": "Enterprise Legacy",
            "passed": length >= 12 and has_upper and has_lower and has_digit and has_symbol,
            "recommended": length >= 14 and not is_common and has_upper and has_lower and has_digit and has_symbol,
            "note": "Classic 4-class complexity rule (≥12 chars, upper/lower/digit/symbol).",
        },
        {
            "standard": "PCI-DSS 4.0",
            "passed": length >= 12 and (has_upper or has_lower) and has_digit,
            "recommended": length >= 15 and not is_common and (has_upper or has_lower) and has_digit,
            "note": "Minimum 12 characters containing both numeric and alphabetic characters.",
        },
    ]


def _check_blocklist(
    password: str,
    blocklist_hashes: set[str] | None = None,
) -> tuple[bool, bool]:
    """Return (exact_or_leet_match, normalized_match)."""
    hashes, normalized_set = load_blocklist_sets()
    lookup_hashes = hashes | blocklist_hashes if blocklist_hashes else hashes

    lower = password.lower().strip()
    leet = normalize_leetspeak(lower)

    exact_hash = hashlib.sha256(lower.encode("utf-8")).hexdigest()
    leet_hash = hashlib.sha256(leet.encode("utf-8")).hexdigest()
    if exact_hash in lookup_hashes or leet_hash in lookup_hashes:
        return True, False

    alpha_only = re.sub(r"[^a-z0-9]", "", leet)
    if alpha_only in normalized_set:
        return True, True
    return False, False


def analyze_password(
    password: str,
    personal_info: list[str] | None = None,
    blocklist_hashes: set[str] | None = None,
    max_length: int = 256,
) -> dict[str, Any]:
    """Perform comprehensive, privacy-safe analysis of a password string."""
    if not isinstance(password, str):
        password = ""

    if len(password) > max_length:
        password = password[:max_length]

    if not password:
        return {
            "empty": True,
            "length": 0,
            "has_uppercase": False,
            "has_lowercase": False,
            "has_number": False,
            "has_special_char": False,
            "has_unicode": False,
            "has_spaces": False,
            "is_common": False,
            "is_mutated_common": False,
            "score": 0,
            "strength_level": "Empty",
            "entropy_bits": 0.0,
            "effective_entropy_bits": 0.0,
            "zxcvbn_score": 0,
            "zxcvbn_guesses_log10": 0.0,
            "crack_times": [],
            "patterns": [],
            "has_pattern": False,
            "policies": [],
            "suggestions": [
                {
                    "code": "empty",
                    "priority": "info",
                    "title": "Enter a password to evaluate",
                    "action": "Analysis runs locally in your browser without sending or storing your password.",
                }
            ],
            "note": "Indicative educational score (0–100); not a mathematical guarantee.",
        }

    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() and not c.isspace() for c in password)
    has_spaces = any(c.isspace() for c in password)
    has_unicode = any(ord(c) > 127 for c in password)

    is_common, is_mutated_common = _check_blocklist(password, blocklist_hashes)
    pattern_report = detect_patterns(password, personal_info=personal_info)

    # Entropy estimation (pool + Shannon blended, then penalized for patterns)
    pool_size = _character_pool_size(password)
    pool_entropy = length * math.log2(pool_size)
    shannon_bits = shannon_entropy_bits(password)
    raw_entropy = min(pool_entropy, shannon_bits * 1.15 + length * 1.2)

    # zxcvbn guessability estimation (truncated to 72 chars for zxcvbn perf safety)
    # Run BOTH raw and l33tspeak-normalized variants (1->i and 1->l) so zxcvbn's
    # full 30k+ word dictionary catches heavily substituted words without hardcoding.
    z_score = 0
    z_log10 = 0.0
    leet_word_caught = False
    if _zxcvbn_eval is not None:
        user_inputs = [p for p in (personal_info or []) if p]
        raw_snippet = password[:72]
        z_res = _zxcvbn_eval(raw_snippet, user_inputs=user_inputs)
        z_score = int(z_res.get("score", 0))
        z_log10 = float(z_res.get("guesses_log10", 0.0))

        # Only run normalized dictionary passes on shorter/single-token passwords
        # where l33tspeak substitution can hide a single dictionary word + suffix.
        has_word_separators = " " in password or len(re.findall(r"[-_./]", password)) >= 2
        if not has_word_separators and length <= 24:
            norm_i = normalize_leetspeak(raw_snippet)
            norm_l = norm_i.replace("i", "l")
            # Build clean alpha-only forms too (so trailing !2025 doesn't interfere with match)
            candidates = {
                norm_i,
                norm_l,
                re.sub(r"[^a-z]+", "", norm_i),
                re.sub(r"[^a-z]+", "", norm_l),
                # Also map '1' explicitly to 'l' directly from raw lowercase
                re.sub(r"[^a-z]+", "", normalize_leetspeak(raw_snippet.replace("1", "l"))),
            }
            candidates = {c for c in candidates if len(c) >= 5}
            best_norm_log10 = z_log10
            for cand in candidates:
                cand_res = _zxcvbn_eval(cand[:72], user_inputs=user_inputs)
                seq = cand_res.get("sequence") or []
                has_real_dict_match = any(
                    m.get("pattern") == "dictionary"
                    and len(str(m.get("token", ""))) >= 6
                    and m.get("dictionary_name") != "user_inputs"
                    for m in seq
                )
                if has_real_dict_match:
                    # Estimate realistic guess cost: dictionary token log10 + small mutation factor
                    cand_log10 = float(cand_res.get("guesses_log10", 0.0))
                    # Penalize dominant dictionary word regardless of trailing digits/symbols
                    dict_tokens = [
                        m for m in seq
                        if m.get("pattern") == "dictionary" and len(str(m.get("token", ""))) >= 6
                    ]
                    longest_tok = max(dict_tokens, key=lambda m: len(str(m.get("token", ""))))
                    tok_log10 = math.log10(max(int(longest_tok.get("rank", 1000)), 1)) + 2.2
                    effective_cand = min(cand_log10 + 1.5, tok_log10)
                    if effective_cand < best_norm_log10:
                        best_norm_log10 = effective_cand
                        z_score = min(z_score, 1)
                        leet_word_caught = True
            z_log10 = best_norm_log10

        z_entropy = z_log10 * math.log2(10)
        if length > 72:
            # Extrapolate carefully beyond zxcvbn's 72-char cap
            z_entropy += (length - 72) * 3.0
            z_log10 = z_entropy / math.log2(10)
    else:
        z_entropy = max(0.0, raw_entropy - pattern_report["penalty_bits"])
        z_log10 = z_entropy / math.log2(10)
        z_score = min(4, int(z_entropy // 18))

    if leet_word_caught and not any(
        i["code"] == "leetspeak_word" for i in pattern_report["issues"]
    ):
        pattern_report["issues"].append(
            {
                "code": "leetspeak_word",
                "label": "Predictable / mutated dictionary word",
                "severity": "high" if length < 16 else "medium",
                "detail": (
                    "Normalized l33tspeak analysis matched a known dictionary word "
                    "with common character substitutions (e.g., @→a, 3→e, 0→o, 1→l/i, 7→t, $→s)."
                ),
            }
        )
        pattern_report["has_pattern"] = True
        pattern_report["penalty_bits"] = round(
            float(pattern_report["penalty_bits"]) + 16.0, 2
        )

    # Effective entropy takes the more conservative estimate after penalties
    penalized_raw = max(0.0, raw_entropy - pattern_report["penalty_bits"])
    effective_entropy = round(min(penalized_raw, z_entropy + 8.0), 1)
    if is_common:
        effective_entropy = min(effective_entropy, 12.0)

    # Composite 0–100 score (never lets short/common/mutated passwords score high)
    base_score = min(100.0, (effective_entropy / 75.0) * 100.0)
    diversity_count = sum((has_upper, has_lower, has_digit, has_symbol))
    has_high_pattern = any(i["severity"] == "high" for i in pattern_report["issues"])
    if diversity_count >= 3 and length >= 12 and not is_common and not has_high_pattern:
        base_score = min(100.0, base_score + 6.0)
    if length >= 16 and not is_common and not pattern_report["issues"]:
        base_score = min(100.0, base_score + 8.0)

    # Hard caps for critical failures
    if is_common:
        score = int(min(base_score, 18))
    elif any(i["code"] == "personal_info" for i in pattern_report["issues"]):
        score = int(min(base_score, 32))
    elif length < 8:
        score = int(min(base_score, 34))
    elif any(i["code"] in {"leetspeak_word", "keyboard_walk", "predictable_suffix"} for i in pattern_report["issues"]) and (length < 15 or effective_entropy < 35.0):
        score = int(min(base_score, 36))
    elif leet_word_caught and length < 16:
        score = int(min(base_score, 36))
    else:
        score = int(max(0, min(100, round(base_score))))

    if score < 40 or is_common or length < 8:
        strength_level = "Weak"
    elif score < 70:
        strength_level = "Medium"
    else:
        strength_level = "Strong"

    guesses = 10 ** min(z_log10, effective_entropy / math.log2(10)) if effective_entropy > 0 else 1.0
    crack_times = estimate_crack_times(guesses)
    policies = evaluate_policies(
        length=length,
        has_upper=has_upper,
        has_lower=has_lower,
        has_digit=has_digit,
        has_symbol=has_symbol,
        is_common=is_common,
        effective_entropy=effective_entropy,
    )

    result: dict[str, Any] = {
        "empty": False,
        "length": length,
        "has_uppercase": has_upper,
        "has_lowercase": has_lower,
        "has_number": has_digit,
        "has_special_char": has_symbol,
        "has_unicode": has_unicode,
        "has_spaces": has_spaces,
        "is_common": is_common,
        "is_mutated_common": is_mutated_common,
        "score": score,
        "strength_level": strength_level,
        "entropy_bits": round(raw_entropy, 1),
        "effective_entropy_bits": effective_entropy,
        "zxcvbn_score": z_score,
        "zxcvbn_guesses_log10": round(z_log10, 2),
        "crack_times": crack_times,
        "patterns": pattern_report["issues"],
        "has_pattern": pattern_report["has_pattern"],
        "policies": policies,
        "note": "Indicative educational score (0–100); not a mathematical guarantee.",
    }
    result["suggestions"] = generate_suggestions(result, pattern_report)
    return result


def generate_password(
    length: int = 20,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically secure random password using `secrets`."""
    length = max(12, min(64, int(length)))
    pools: list[str] = []
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}?")

    if not pools:
        pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]

    if exclude_ambiguous:
        pools = ["".join(ch for ch in pool if ch not in AMBIGUOUS_CHARS) for pool in pools]
        pools = [p for p in pools if p]

    combined = "".join(pools)
    chars = [secrets.choice(pool) for pool in pools if len(pools) <= length]
    while len(chars) < length:
        chars.append(secrets.choice(combined))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(
    word_count: int = 4,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = True,
) -> str:
    """Generate a memorable Diceware-style passphrase with CSPRNG randomness."""
    word_count = max(3, min(8, int(word_count)))
    if separator not in {"-", "_", ".", " ", ""}:
        separator = "-"

    words = [secrets.choice(PASSPHRASE_WORDS) for _ in range(word_count)]
    if capitalize:
        words = [w.capitalize() for w in words]
    if include_number:
        idx = secrets.randbelow(len(words))
        words[idx] = f"{words[idx]}{secrets.randbelow(90) + 10}"
    return separator.join(words)
