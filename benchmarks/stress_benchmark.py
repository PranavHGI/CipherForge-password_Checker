"""500-password unseen holdout stress benchmark (deterministic seed=42).

Evaluates generalization across 8 diverse categories including tricky,
unseen l33tspeak mutations, regional names/dates, keyboard walks,
predictable phrases, borderline medium strings, and strong random/passphrases.

Does NOT leak test samples into CipherForge's blocklist — measures real
out-of-sample performance honestly.

Run: python benchmarks/stress_benchmark.py
Outputs: benchmarks/stress_benchmark_results.json
"""

from __future__ import annotations

import json
import random
import re
import string
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zxcvbn import zxcvbn as zxcvbn_eval

from analyzer.password_checker import analyze_password

Sample = tuple[str, str, str, list[str]]  # (password, expected, category, personal_info)

LEET_SUBS = {
    "a": "@",
    "e": "3",
    "i": "!",
    "o": "0",
    "s": "$",
    "l": "1",
    "t": "7",
}


def _leet_mutate(word: str, rng: random.Random, prob: float = 0.65) -> str:
    out = []
    for ch in word:
        if ch.lower() in LEET_SUBS and rng.random() < prob:
            out.append(LEET_SUBS[ch.lower()])
        else:
            out.append(ch.upper() if rng.random() < 0.2 else ch)
    return "".join(out)


def build_dataset(seed: int = 42) -> list[Sample]:
    rng = random.Random(seed)
    samples: list[Sample] = []

    # 1. Common weak (60)
    common_bases = [
        "123456", "password", "12345678", "qwerty", "123456789", "admin123",
        "welcome", "letmein", "monkey", "dragon", "iloveyou", "sunshine",
        "princess", "football", "baseball", "cricket", "master", "shadow",
        "superman", "batman", "trustno1", "starwars", "hello123", "secret",
        "login", "default", "changeme", "pass1234", "qwerty123", "asdfgh",
        "zxcvbn", "111111", "000000", "654321", "987654321", "121212",
        "112233", "123123", "7777777", "88888888", "999999", "222222",
        "india123", "mumbai123", "delhi123", "rahul123", "amit123", "priya123",
        "google123", "apple123", "coffee123", "ninja123", "matrix123", "hacker123",
        "demo123", "test123", "temp123", "root123", "user123", "guest",
    ]
    for pwd in common_bases:
        samples.append((pwd, "Weak", "common_weak", []))

    # 2. Unseen l33tspeak / mutated weak (80) — NOT exact blocklist matches
    unseen_words = [
        "football", "cricket", "sunshine", "butterfly", "chocolate", "diamond",
        "pokemon", "naruto", "avengers", "marvel", "liverpool", "barcelona",
        "chelsea", "arsenal", "chelsea", "elephant", "hospital", "computer",
        "internet", "keyboard", "mountain", "pineapple", "strawberry", "umbrella",
        "mercedes", "ferrari", "lamborghini", "whatsapp", "instagram", "facebook",
        "youtube", "netflix", "spotify", "amazon", "microsoft", "samsung",
        "password", "welcome", "administrator", "security", "freedom", "justice",
        "victory", "champion", "warrior", "phoenix", "panther", "tiger",
        "shadow", "dragon", "monkey", "dolphin", "penguin", "octopus",
        "sapphire", "emerald", "platinum", "golden", "silver", "bronze",
    ]
    suffixes = ["!", "@1", "#12", "@123", "!2024", "@2025", "!2026", "123!", "99@", "#2023", "_01", ".123"]
    for i in range(80):
        w = unseen_words[i % len(unseen_words)]
        mutated = _leet_mutate(w, rng, prob=0.7)
        if mutated == w:
            mutated = w.capitalize()
        suf = suffixes[i % len(suffixes)]
        samples.append((f"{mutated}{suf}", "Weak", "unseen_mutated_weak", []))

    # 3. Personal-context weak (60)
    names = [
        "rohan", "ananya", "vikram", "sneha", "kabir", "meera", "arjun", "divya",
        "karan", "pooja", "nikhil", "tanya", "siddharth", "isha", "varun", "kavya",
        "james", "sarah", "michael", "emily", "daniel", "sophia", "david", "emma",
        "oliver", "lucas", "noah", "mia", "ava", "ethan",
    ]
    cities = ["pune", "jaipur", "chennai", "hyderabad", "london", "tokyo", "boston", "berlin", "dubai", "delhi"]
    for i in range(60):
        name = names[i % len(names)]
        year = str(1985 + (i % 38))
        city = cities[i % len(cities)]
        pattern = i % 4
        if pattern == 0:
            pwd = f"{name.capitalize()}@{year}"
            pinfo = [name, year]
        elif pattern == 1:
            pwd = f"{name.capitalize()}_{city}!1"
            pinfo = [name, city]
        elif pattern == 2:
            pwd = f"{name}.{year}#"
            pinfo = [f"{name}.{year}@example.com"]
        else:
            pwd = f"{name.capitalize()}!{rng.randint(10, 999)}{year[-2:]}"
            pinfo = [name, year]
        samples.append((pwd, "Weak", "personal_context_weak", pinfo))

    # 4. Keyboard walks / sequences / repeats (70)
    walks = [
        "qwertyuiop", "poiuytrewq", "asdfghjkl", "lkjhgfdsa", "zxcvbnm",
        "mnbvcxz", "1qaz2wsx", "1q2w3e4r", "1q2w3e4r5t", "qazwsxedc",
        "2wsx3edc", "3edc4rfv", "4rfv5tgb", "zaq1xsw2", "qwertzui",
    ]
    seq_bases = [
        "12345678", "23456789", "98765432", "87654321", "abcdefgh", "bcdefghi",
        "zyxwvuts", "mnopqrst", "abc12345", "1234abcd", "abcd1234", "xyz98765",
    ]
    repeat_bases = ["aaaa", "bbbb", "1111", "2222", "xxxx", "zzzz", "abcabc", "123123", "xyzxyz", "qweqwe"]
    for i in range(70):
        kind = i % 3
        if kind == 0:
            base = walks[i % len(walks)]
            pwd = f"{base.capitalize()}{rng.choice(['!', '@', '#'])}{rng.randint(1, 99)}"
        elif kind == 1:
            base = seq_bases[i % len(seq_bases)]
            pwd = f"{base.capitalize()}{rng.choice(['!', '@', '$', '#'])}"
        else:
            base = repeat_bases[i % len(repeat_bases)]
            pwd = f"{base}{rng.choice(['!', '@', '#'])}{rng.choice(['A', 'B', '1', '9'])}!"
        samples.append((pwd, "Weak", "keyboard_seq_repeat", []))

    # 5. Predictable dates & seasonal phrases (50)
    months = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]
    for i in range(50):
        if i % 2 == 0:
            day = f"{(i % 28) + 1:02d}"
            mon = f"{(i % 12) + 1:02d}"
            yr = str(1990 + (i % 36))
            pwd = f"{day}{mon}{yr}"
        else:
            m = months[i % len(months)]
            yr = str(2020 + (i % 7))
            pwd = f"{m}@{yr}!"
        samples.append((pwd, "Weak", "date_seasonal_weak", []))

    # 6. Borderline Medium (60) — 8–10 char truly random mixed chars
    charset_med = string.ascii_lowercase + string.ascii_uppercase + string.digits + "!@#$%^&*"
    for i in range(60):
        length = 8 if i % 3 == 0 else (9 if i % 3 == 1 else 10)
        while True:
            chars = [
                rng.choice(string.ascii_lowercase),
                rng.choice(string.ascii_uppercase),
                rng.choice(string.digits),
                rng.choice("!@#$%^&*"),
            ]
            chars += [rng.choice(charset_med) for _ in range(length - 4)]
            rng.shuffle(chars)
            cand = "".join(chars)
            if not re.search(r"(.)\1{2,}", cand) and not re.search(r"19[5-9]\d|20[0-3]\d", cand):
                samples.append((cand, "Medium", "borderline_medium", []))
                break

    # 7. Strong random passphrases (60) — 4 to 6 unrelated words
    vocab = [
        "amber", "anchor", "apricot", "atlas", "badger", "bamboo", "beacon", "breeze",
        "bridge", "cactus", "canyon", "carbon", "cedar", "cipher", "citadel", "cobalt",
        "comet", "compass", "copper", "coral", "cosmos", "crater", "crimson", "crystal",
        "dagger", "delta", "desert", "dolphin", "drift", "eclipse", "ember", "emerald",
        "falcon", "feather", "ferry", "fjord", "flint", "forest", "fossil", "frost",
        "galaxy", "garden", "garnet", "geyser", "glacier", "granite", "harbor", "hazel",
        "horizon", "indigo", "island", "ivory", "jasper", "jigsaw", "jungle", "kayak",
        "lantern", "laurel", "ledger", "lemon", "lichen", "linden", "lotus", "lumen",
        "magnet", "mango", "marble", "meadow", "meteor", "mirror", "monarch", "mosaic",
        "nectar", "nebula", "nickel", "nutmeg", "oasis", "obsidian", "ocean", "olive",
        "onyx", "orchid", "osprey", "otter", "oxygen", "paddle", "panther", "pebble",
        "pelican", "pepper", "phoenix", "pillar", "planet", "plasma", "polar", "prism",
        "quartz", "quiver", "radar", "rapids", "raven", "redwood", "ribbon", "ridge",
        "ripple", "river", "rocket", "saffron", "saturn", "sequoia", "shield", "silver",
        "skyline", "solstice", "sparrow", "spruce", "summit", "sunset", "tempest",
        "thunder", "timber", "topaz", "tundra", "tunnel", "turbine", "valley", "vector",
        "velvet", "vertex", "vessel", "violet", "voyage", "walnut", "willow", "zenith",
    ]
    seps = ["-", "_", ".", " ", "!"]
    for i in range(60):
        wc = 4 if i % 3 == 0 else (5 if i % 3 == 1 else 6)
        words = rng.sample(vocab, wc)
        if i % 2 == 0:
            words = [w.capitalize() for w in words]
        idx = rng.randrange(wc)
        words[idx] += str(rng.randint(10, 99))
        sep = seps[i % len(seps)]
        samples.append((sep.join(words), "Strong", "strong_passphrase", []))

    # 8. Strong CSPRNG-style random passwords (60) — 16 to 26 chars
    charset_strong = string.ascii_lowercase + string.ascii_uppercase + string.digits + "!@#$%^&*()-_=+[]?"
    for i in range(60):
        length = 16 + (i % 11)
        chars = [
            rng.choice(string.ascii_lowercase),
            rng.choice(string.ascii_uppercase),
            rng.choice(string.digits),
            rng.choice("!@#$%^&*()-_=+[]?"),
        ]
        chars += [rng.choice(charset_strong) for _ in range(length - 4)]
        rng.shuffle(chars)
        samples.append(("".join(chars), "Strong", "strong_random", []))

    return samples


def basic_composition_checker(pwd: str) -> str:
    classes = sum(
        [
            bool(re.search(r"[a-z]", pwd)),
            bool(re.search(r"[A-Z]", pwd)),
            bool(re.search(r"\d", pwd)),
            bool(re.search(r"[^a-zA-Z0-9\s]", pwd)),
        ]
    )
    if len(pwd) >= 8 and classes == 4:
        return "Strong"
    if len(pwd) >= 8 and classes >= 2:
        return "Medium"
    return "Weak"


def legacy_password_meter(pwd: str) -> str:
    score = len(pwd) * 4
    n_upper = sum(1 for c in pwd if c.isupper())
    n_lower = sum(1 for c in pwd if c.islower())
    n_digit = sum(1 for c in pwd if c.isdigit())
    n_symbol = sum(1 for c in pwd if not c.isalnum())
    if n_upper:
        score += (len(pwd) - n_upper) * 2
    if n_lower:
        score += (len(pwd) - n_lower) * 2
    if n_digit:
        score += n_digit * 4
    if n_symbol:
        score += n_symbol * 6
    if n_upper + n_lower == len(pwd):
        score -= len(pwd)
    if n_digit == len(pwd):
        score -= len(pwd)
    score -= sum(1 for i in range(1, len(pwd)) if pwd[i] == pwd[i - 1]) * 2
    score = max(0, min(100, score))
    if score >= 70:
        return "Strong"
    if score >= 40:
        return "Medium"
    return "Weak"


def zxcvbn_standalone(pwd: str, personal_info: list[str]) -> str:
    score = zxcvbn_eval(pwd[:72], user_inputs=personal_info)["score"]
    return "Weak" if score <= 1 else ("Medium" if score == 2 else "Strong")


def cipherforge_checker(pwd: str, personal_info: list[str]) -> str:
    return str(analyze_password(pwd, personal_info=personal_info)["strength_level"])


def evaluate(name: str, fn, dataset: list[Sample]) -> dict[str, Any]:
    start = time.perf_counter()
    exact_correct = 0
    weak_total = weak_caught = false_accept_strong = false_accept_nonweak = 0
    strong_total = false_reject_weak = 0
    tp = fp = 0
    per_cat: dict[str, dict[str, int]] = {}
    sample_misses: list[dict[str, str]] = []

    for pwd, expected, cat, pinfo in dataset:
        pred = fn(pwd, pinfo)
        per_cat.setdefault(cat, {"correct": 0, "total": 0})
        per_cat[cat]["total"] += 1
        if pred == expected:
            exact_correct += 1
            per_cat[cat]["correct"] += 1
        elif len(sample_misses) < 12 and "VaultGuard" in name:
            sample_misses.append(
                {"category": cat, "expected": expected, "predicted": pred, "length": str(len(pwd))}
            )

        if expected == "Weak":
            weak_total += 1
            if pred == "Weak":
                weak_caught += 1
                tp += 1
            else:
                false_accept_nonweak += 1
                if pred == "Strong":
                    false_accept_strong += 1
        elif pred == "Weak":
            fp += 1

        if expected == "Strong":
            strong_total += 1
            if pred == "Weak":
                false_reject_weak += 1

    elapsed_ms = (time.perf_counter() - start) * 1000
    n = len(dataset)
    acc = exact_correct / n * 100.0
    rec = weak_caught / weak_total * 100.0
    prec = tp / (tp + fp) * 100.0 if (tp + fp) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    far_strong = false_accept_strong / weak_total * 100.0
    frr_weak = false_reject_weak / strong_total * 100.0

    return {
        "name": name,
        "total_samples": n,
        "exact_correct": exact_correct,
        "accuracy_pct": round(acc, 1),
        "weak_detection_recall_pct": round(rec, 1),
        "weak_precision_pct": round(prec, 1),
        "weak_f1_pct": round(f1, 1),
        "false_accept_strong_count": false_accept_strong,
        "false_accept_strong_pct": round(far_strong, 1),
        "false_reject_strong_count": false_reject_weak,
        "false_reject_strong_pct": round(frr_weak, 1),
        "latency_total_ms": round(elapsed_ms, 2),
        "latency_per_pwd_ms": round(elapsed_ms / n, 3),
        "category_accuracy_pct": {
            k: round(v["correct"] / v["total"] * 100.0, 1) for k, v in per_cat.items()
        },
        "sample_misses_redacted": sample_misses,
    }


def main() -> None:
    dataset = build_dataset(seed=42)
    engines = [
        ("Basic Regex Checker", lambda p, pi: basic_composition_checker(p)),
        ("Legacy Score Meter", lambda p, pi: legacy_password_meter(p)),
        ("Dropbox zxcvbn", zxcvbn_standalone),
        ("CipherForge Hybrid (Ours)", cipherforge_checker),
    ]
    results = [evaluate(name, fn, dataset) for name, fn in engines]
    vg = results[-1]
    improvements = []
    for base in results[:-1]:
        acc_gain = round(vg["accuracy_pct"] - base["accuracy_pct"], 1)
        acc_rel = round(acc_gain / base["accuracy_pct"] * 100.0, 1) if base["accuracy_pct"] else 0.0
        rec_gain = round(vg["weak_detection_recall_pct"] - base["weak_detection_recall_pct"], 1)
        far_red = round(base["false_accept_strong_pct"] - vg["false_accept_strong_pct"], 1)
        improvements.append(
            {
                "baseline": base["name"],
                "accuracy_point_gain": acc_gain,
                "accuracy_relative_gain_pct": acc_rel,
                "weak_recall_point_gain": rec_gain,
                "false_accept_reduction_pct": far_red,
            }
        )

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": 42,
        "dataset_size": len(dataset),
        "engines": results,
        "improvements_vs_baselines": improvements,
    }
    out = Path(__file__).resolve().parent / "stress_benchmark_results.json"
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"500-Password Unseen Stress Benchmark (seed=42, n={len(dataset)}):\n")
    for eng in results:
        print(
            f"- {eng['name']:26s} | Acc: {eng['accuracy_pct']:5.1f}% | "
            f"Weak Recall: {eng['weak_detection_recall_pct']:5.1f}% | "
            f"F1: {eng['weak_f1_pct']:5.1f}% | "
            f"False Strong: {eng['false_accept_strong_pct']:5.1f}% ({eng['false_accept_strong_count']}) | "
            f"Avg: {eng['latency_per_pwd_ms']:.3f} ms"
        )
    print("\nCipherForge Improvements vs Baselines:")
    for imp in improvements:
        print(
            f"  vs {imp['baseline']:22s} | Acc +{imp['accuracy_point_gain']:5.1f} pp "
            f"(+{imp['accuracy_relative_gain_pct']:5.1f}% rel) | "
            f"Weak Recall +{imp['weak_recall_point_gain']:5.1f} pp | "
            f"False-Strong -{imp['false_accept_reduction_pct']:5.1f} pp"
        )
    print("\nPer-Category Accuracy (CipherForge Hybrid):")
    for cat, pct in vg["category_accuracy_pct"].items():
        print(f"  - {cat:24s}: {pct:5.1f}%")
    if vg["sample_misses_redacted"]:
        print("\nSample Misses (category / expected / predicted / len):")
        for m in vg["sample_misses_redacted"][:10]:
            print(f"  - {m['category']}: exp={m['expected']} pred={m['predicted']} len={m['length']}")


if __name__ == "__main__":
    main()
