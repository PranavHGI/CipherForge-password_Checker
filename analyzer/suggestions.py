"""Dynamic, actionable password improvement suggestion generator."""

from __future__ import annotations

from typing import Any


def generate_suggestions(
    analysis: dict[str, Any],
    pattern_report: dict[str, Any],
) -> list[dict[str, str]]:
    """Build prioritized recommendations based on detected weaknesses."""
    suggestions: list[dict[str, str]] = []
    seen_codes: set[str] = set()

    def add(code: str, priority: str, title: str, action: str) -> None:
        if code not in seen_codes:
            seen_codes.add(code)
            suggestions.append(
                {
                    "code": code,
                    "priority": priority,
                    "title": title,
                    "action": action,
                }
            )

    if analysis.get("is_common"):
        add(
            "common_password",
            "critical",
            "Replace this commonly breached password",
            "This password appears in known weak/common password lists. Choose a completely unique passphrase or use the generator.",
        )

    issue_codes = {issue["code"] for issue in pattern_report.get("issues", [])}

    if "personal_info" in issue_codes:
        add(
            "personal_info",
            "critical",
            "Remove personal information",
            "Do not include names, email prefixes, usernames, or birth years. Attackers scrape these first for targeted guessing.",
        )

    if "leetspeak_word" in issue_codes:
        add(
            "leetspeak_word",
            "high",
            "Avoid simple symbol substitutions on common words",
            "Replacing letters like a→@, o→0, s→$ (e.g., P@ssw0rd!) is trivial for modern cracking rules to reverse.",
        )

    if "keyboard_walk" in issue_codes:
        add(
            "keyboard_walk",
            "high",
            "Break up keyboard patterns",
            "Avoid adjacent keys such as 'qwerty', 'asdf', or '1qaz'. Mix unrelated words or random characters instead.",
        )

    if "sequential_pattern" in issue_codes:
        add(
            "sequential_pattern",
            "high",
            "Avoid sequential numbers or letters",
            "Sequences like '1234', 'abcd', or '9876' dramatically reduce crack time.",
        )

    if "repeated_chars" in issue_codes or "repeated_pattern" in issue_codes:
        add(
            "repetition",
            "high",
            "Eliminate repeated characters or chunks",
            "Repeating characters ('aaaa') or blocks ('123123') add length without adding real security.",
        )

    if "predictable_suffix" in issue_codes:
        add(
            "predictable_suffix",
            "high",
            "Move away from Word + Symbol + Digits templates",
            "Patterns like 'Name@123' are the #1 template targeted by automated rule-based password crackers.",
        )

    if "year_pattern" in issue_codes or "date_pattern" in issue_codes:
        add(
            "date_pattern",
            "medium",
            "Avoid calendar years and dates",
            "Recent years (e.g., 2024, 2025, 2026) and birthday formats are guessed in milliseconds during offline attacks.",
        )

    if "numeric_only" in issue_codes:
        add(
            "numeric_only",
            "critical",
            "Do not use digits alone",
            "Unless this is a hardware-rate-limited PIN, combine words or mixed character classes for exponentially larger keyspace.",
        )

    length = int(analysis.get("length", 0))
    if length < 8:
        add(
            "length_critical",
            "critical",
            "Increase length immediately (aim for 15+ characters)",
            "Short passwords fall quickly to GPU brute force. Adding length beats adding symbols every time (NIST SP 800-63B).",
        )
    elif length < 12:
        add(
            "length_medium",
            "high",
            "Extend to at least 12–16 characters",
            "Try a 4-word random passphrase (e.g., four unrelated words separated by symbols or spaces).",
        )
    elif length < 15 and analysis.get("strength_level") != "Strong":
        add(
            "length_bonus",
            "medium",
            "Consider 15+ characters for long-term resilience",
            "15 or more unpredictable characters provide strong resistance even against fast offline GPU cracking.",
        )

    # Secondary diversity notes (never force rigid composition per NIST guidance)
    has_upper = bool(analysis.get("has_uppercase"))
    has_lower = bool(analysis.get("has_lowercase"))
    has_digit = bool(analysis.get("has_number"))
    has_symbol = bool(analysis.get("has_special_char"))
    missing = sum(not flag for flag in (has_upper, has_lower, has_digit, has_symbol))
    if length < 20 and missing >= 2:
        add(
            "diversity_tip",
            "low",
            "Add variety or extra words",
            "Mixing character types helps shorter passwords, though adding another random word gives even stronger protection.",
        )

    if not suggestions and analysis.get("strength_level") == "Strong":
        add(
            "strong_hygiene",
            "info",
            "Strong candidate — keep it unique",
            "Use a trusted password manager so you never reuse this password, and enable MFA/2FA wherever supported.",
        )

    return suggestions
