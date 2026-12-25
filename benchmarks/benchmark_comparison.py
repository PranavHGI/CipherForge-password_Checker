"""Real, reproducible benchmark comparing password strength engines.

Compares:
1. Basic Composition Checker (typical login-form regex rule)
2. Legacy Score Meter (PasswordMeter.com-style additive scoring)
3. Dropbox zxcvbn (standalone open-source pattern estimator)
4. CipherForge Hybrid Engine (this project)

Evaluates on a curated, labeled synthetic dataset of 60 passwords covering
common, l33tspeak-mutated, personal-context, keyboard-walk, sequential,
borderline medium, and genuinely strong random/passphrase candidates.

Run: python benchmarks/benchmark_comparison.py
Outputs: benchmarks/benchmark_results.json
"""

from __future__ import annotations

import json
import re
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

# (password, expected_label, category, optional_personal_context)
# expected_label: "Weak" | "Medium" | "Strong"
BENCHMARK_DATASET: list[tuple[str, str, str, list[str]]] = [
    # 1. Trivial / common weak (10)
    ("123456", "Weak", "common_weak", []),
    ("password", "Weak", "common_weak", []),
    ("password123", "Weak", "common_weak", []),
    ("admin123", "Weak", "common_weak", []),
    ("welcome123", "Weak", "common_weak", []),
    ("qwerty", "Weak", "common_weak", []),
    ("letmein", "Weak", "common_weak", []),
    ("iloveyou", "Weak", "common_weak", []),
    ("111111", "Weak", "common_weak", []),
    ("dragon123", "Weak", "common_weak", []),
    # 2. L33tspeak / mutated weak that fool naive composition rules (12)
    ("P@ssw0rd!", "Weak", "mutated_weak", []),
    ("P@ssw0rd123!", "Weak", "mutated_weak", []),
    ("Adm1n@123", "Weak", "mutated_weak", []),
    ("W3lc0me@2025", "Weak", "mutated_weak", []),
    ("Qw3rty!123", "Weak", "mutated_weak", []),
    ("Pass@1234", "Weak", "mutated_weak", []),
    ("S3cr3t!1", "Weak", "mutated_weak", []),
    ("H3ll0@123", "Weak", "mutated_weak", []),
    ("Dr@g0n!23", "Weak", "mutated_weak", []),
    ("M0nkey@2024", "Weak", "mutated_weak", []),
    ("Indi@1234", "Weak", "mutated_weak", []),
    ("L0v3y0u!9", "Weak", "mutated_weak", []),
    # 3. Personal-context targeted weak (8)
    ("Rahul@1998", "Weak", "personal_context", ["rahul", "1998"]),
    ("Rahul#2025!", "Weak", "personal_context", ["rahul", "rahul.sharma@example.com"]),
    ("PriyaK@99", "Weak", "personal_context", ["priya", "1999"]),
    ("Atharv!2024", "Weak", "personal_context", ["atharv"]),
    ("JohnSmith@12", "Weak", "personal_context", ["john", "smith"]),
    ("Amit_Mumbai1!", "Weak", "personal_context", ["amit", "mumbai"]),
    ("Neha1995@pass", "Weak", "personal_context", ["neha", "1995"]),
    ("Sagar.Tech@9", "Weak", "personal_context", ["sagar"]),
    # 4. Keyboard walks / sequences / repeats (10)
    ("1qaz2wsx!A", "Weak", "keyboard_seq", []),
    ("Qwertyuiop@1", "Weak", "keyboard_seq", []),
    ("Asdfghjkl!2", "Weak", "keyboard_seq", []),
    ("Zxcvbnm@123", "Weak", "keyboard_seq", []),
    ("Abc12345!", "Weak", "keyboard_seq", []),
    ("Aaaa1111!", "Weak", "keyboard_seq", []),
    ("1234Abcd@", "Weak", "keyboard_seq", []),
    ("Qazwsx!23", "Weak", "keyboard_seq", []),
    ("987654321aA!", "Weak", "keyboard_seq", []),
    ("AbcAbc123!", "Weak", "keyboard_seq", []),
    # 5. Borderline Medium (6)
    ("V9#kLp2x", "Medium", "borderline", []),
    ("mR4$tQ8n", "Medium", "borderline", []),
    ("K7!wN2qP9", "Medium", "borderline", []),
    ("pX3@bH8zR", "Medium", "borderline", []),
    ("tG6^vM1dK", "Medium", "borderline", []),
    ("cL9!jF4sW", "Medium", "borderline", []),
    # 6. Strong random & long passphrases (14)
    ("correct-horse-battery-staple-94", "Strong", "strong_passphrase", []),
    ("Cedar!Harbor7_Lantern-Drift", "Strong", "strong_passphrase", []),
    ("obsidian kettle prism 83 voyage", "Strong", "strong_passphrase", []),
    ("Falcon9_Canyon-Ember_Quartz!", "Strong", "strong_passphrase", []),
    ("velvet-compass-ripple-47-summit", "Strong", "strong_passphrase", []),
    ("x7#Qm9!pL2$vR8@zK4&wN", "Strong", "strong_random", []),
    ("J4!nW8@cT2#bM6$fH9%rK", "Strong", "strong_random", []),
    ("q9*R3!zV7^mP1&kD5$wX2", "Strong", "strong_random", []),
    ("B2%tY6@hN9#gL4!xQ8$cZ", "Strong", "strong_random", []),
    ("u8$F4!pK2@mS7#jR9%vT3", "Strong", "strong_random", []),
    ("bamboo-eclipse-saffron-62-tundra", "Strong", "strong_passphrase", []),
    ("Mango!Glacier42-Osprey-Zenith", "Strong", "strong_passphrase", []),
    ("café-lumen-74-fjord-copper", "Strong", "strong_passphrase", []),
    ("9#kR2!mV6$pT8@bW4&xQ7z", "Strong", "strong_random", []),
]


def basic_composition_checker(pwd: str) -> str:
    """Typical login-form regex rule: >=8 chars + upper + lower + digit + symbol."""
    length = len(pwd)
    classes = sum(
        [
            bool(re.search(r"[a-z]", pwd)),
            bool(re.search(r"[A-Z]", pwd)),
            bool(re.search(r"\d", pwd)),
            bool(re.search(r"[^a-zA-Z0-9\s]", pwd)),
        ]
    )
    if length >= 8 and classes == 4:
        return "Strong"
    if length >= 8 and classes >= 2:
        return "Medium"
    return "Weak"


def legacy_password_meter(pwd: str) -> str:
    """Simplified PasswordMeter.com-style additive scoring."""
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
    # Minimal repeat deduction
    repeats = sum(1 for i in range(1, len(pwd)) if pwd[i] == pwd[i - 1])
    score -= repeats * 2
    score = max(0, min(100, score))
    if score >= 70:
        return "Strong"
    if score >= 40:
        return "Medium"
    return "Weak"


def zxcvbn_standalone(pwd: str, personal_info: list[str]) -> str:
    """Standalone Dropbox zxcvbn score mapping (0-1 Weak, 2 Medium, 3-4 Strong)."""
    res = zxcvbn_eval(pwd[:72], user_inputs=personal_info)
    score = res["score"]
    if score <= 1:
        return "Weak"
    if score == 2:
        return "Medium"
    return "Strong"


def cipherforge_checker(pwd: str, personal_info: list[str]) -> str:
    """Our CipherForge hybrid analyzer."""
    res = analyze_password(pwd, personal_info=personal_info)
    return str(res["strength_level"])


def evaluate_engine(name: str, fn) -> dict[str, Any]:
    start = time.perf_counter()
    exact_correct = 0
    weak_total = 0
    weak_caught = 0
    false_accept_strong = 0  # Weak password falsely rated Strong (critical risk)
    false_accept_nonweak = 0  # Weak password rated Medium or Strong
    strong_total = 0
    false_reject_weak = 0  # Strong password falsely rated Weak
    tp_weak = 0
    fp_weak = 0
    fn_weak = 0
    per_category: dict[str, dict[str, int]] = {}

    for pwd, expected, cat, pinfo in BENCHMARK_DATASET:
        pred = fn(pwd, pinfo)
        per_category.setdefault(cat, {"correct": 0, "total": 0})
        per_category[cat]["total"] += 1
        if pred == expected:
            exact_correct += 1
            per_category[cat]["correct"] += 1

        if expected == "Weak":
            weak_total += 1
            if pred == "Weak":
                weak_caught += 1
                tp_weak += 1
            else:
                fn_weak += 1
                false_accept_nonweak += 1
                if pred == "Strong":
                    false_accept_strong += 1
        else:
            if pred == "Weak":
                fp_weak += 1

        if expected == "Strong":
            strong_total += 1
            if pred == "Weak":
                false_reject_weak += 1

    elapsed_ms = (time.perf_counter() - start) * 1000
    total = len(BENCHMARK_DATASET)
    accuracy = (exact_correct / total) * 100.0
    weak_recall = (weak_caught / weak_total) * 100.0 if weak_total else 0.0
    precision = (tp_weak / (tp_weak + fp_weak)) * 100.0 if (tp_weak + fp_weak) else 0.0
    f1 = (
        (2 * precision * weak_recall / (precision + weak_recall))
        if (precision + weak_recall)
        else 0.0
    )
    far_strong = (false_accept_strong / weak_total) * 100.0 if weak_total else 0.0
    frr_weak = (false_reject_weak / strong_total) * 100.0 if strong_total else 0.0

    cat_accuracy = {
        k: round((v["correct"] / v["total"]) * 100.0, 1)
        for k, v in per_category.items()
    }

    return {
        "name": name,
        "total_samples": total,
        "exact_correct": exact_correct,
        "accuracy_pct": round(accuracy, 1),
        "weak_detection_recall_pct": round(weak_recall, 1),
        "weak_precision_pct": round(precision, 1),
        "weak_f1_pct": round(f1, 1),
        "false_accept_strong_count": false_accept_strong,
        "false_accept_strong_pct": round(far_strong, 1),
        "false_reject_strong_count": false_reject_weak,
        "false_reject_strong_pct": round(frr_weak, 1),
        "latency_total_ms": round(elapsed_ms, 2),
        "latency_per_pwd_ms": round(elapsed_ms / total, 3),
        "category_accuracy_pct": cat_accuracy,
    }


def run_benchmark() -> dict[str, Any]:
    engines = [
        ("Basic Regex Checker", lambda p, pi: basic_composition_checker(p)),
        ("Legacy Score Meter", lambda p, pi: legacy_password_meter(p)),
        ("Dropbox zxcvbn", zxcvbn_standalone),
        ("CipherForge Hybrid (Ours)", cipherforge_checker),
    ]
    results = [evaluate_engine(name, fn) for name, fn in engines]
    vg = results[-1]

    improvements = []
    for base in results[:-1]:
        acc_delta = round(vg["accuracy_pct"] - base["accuracy_pct"], 1)
        acc_rel = (
            round(((vg["accuracy_pct"] - base["accuracy_pct"]) / base["accuracy_pct"]) * 100.0, 1)
            if base["accuracy_pct"] > 0
            else 0.0
        )
        recall_delta = round(
            vg["weak_detection_recall_pct"] - base["weak_detection_recall_pct"], 1
        )
        far_reduction = round(
            base["false_accept_strong_pct"] - vg["false_accept_strong_pct"], 1
        )
        improvements.append(
            {
                "baseline": base["name"],
                "accuracy_point_gain": acc_delta,
                "accuracy_relative_gain_pct": acc_rel,
                "weak_recall_point_gain": recall_delta,
                "false_accept_reduction_pct": far_reduction,
            }
        )

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_note": (
            "Synthetic benchmark dataset of 60 labeled test passwords across 6 categories "
            "(10 common weak, 12 l33tspeak-mutated weak, 8 personal-context weak, "
            "10 keyboard/sequence weak, 6 borderline medium, 14 strong random/passphrase)."
        ),
        "dataset_size": len(BENCHMARK_DATASET),
        "engines": results,
        "improvements_vs_baselines": improvements,
    }

    out_path = Path(__file__).resolve().parent / "benchmark_results.json"
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    report = run_benchmark()
    print(f"Benchmark completed on {report['dataset_size']} synthetic passwords:\n")
    for eng in report["engines"]:
        print(
            f"- {eng['name']:26s} | Acc: {eng['accuracy_pct']:5.1f}% | "
            f"Weak Recall: {eng['weak_detection_recall_pct']:5.1f}% | "
            f"F1: {eng['weak_f1_pct']:5.1f}% | "
            f"False Strong (risk): {eng['false_accept_strong_pct']:5.1f}% | "
            f"Avg: {eng['latency_per_pwd_ms']:.3f} ms"
        )
    print("\nCipherForge Improvements:")
    for imp in report["improvements_vs_baselines"]:
        print(
            f"  vs {imp['baseline']:22s} | Accuracy +{imp['accuracy_point_gain']:5.1f} pp "
            f"(+{imp['accuracy_relative_gain_pct']:5.1f}% relative) | "
            f"Weak Recall +{imp['weak_recall_point_gain']:5.1f} pp | "
            f"False-Strong Reduction -{imp['false_accept_reduction_pct']:5.1f} pp"
        )
