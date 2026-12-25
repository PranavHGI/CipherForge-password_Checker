"""Unit tests for CipherForge password analyzer and generators."""

from __future__ import annotations

import pytest

from analyzer.password_checker import (
    analyze_password,
    generate_passphrase,
    generate_password,
)


def test_empty_password():
    res = analyze_password("")
    assert res["empty"] is True
    assert res["strength_level"] == "Empty"
    assert res["score"] == 0


@pytest.mark.parametrize(
    "weak_pwd",
    [
        "123456",
        "password",
        "admin123",
        "qwerty",
        "P@ssw0rd!",
        "P@ssw0rd123!",
        "Adm1n@123",
        "W3lc0me@2025",
        "Ch0c0l@73!2025",
        "$un$h!n3#12",
        "f@c3B00k@2025",
    ],
)
def test_common_and_mutated_passwords_are_weak(weak_pwd: str):
    res = analyze_password(weak_pwd)
    assert res["strength_level"] == "Weak", f"Expected Weak for {weak_pwd}, got {res}"
    assert res["score"] < 40


def test_personal_context_detection():
    res = analyze_password("Rahul@1998", personal_info=["rahul", "1998"])
    assert res["strength_level"] == "Weak"
    codes = {p["code"] for p in res["patterns"]}
    assert "personal_info" in codes


@pytest.mark.parametrize(
    "strong_pwd",
    [
        "obsidian kettle prism 83 voyage",
        "Cedar!Harbor7_Lantern-Drift",
        "x7#Qm9!pL2$vR8@zK4&wN",
        "café-lumen-74-fjord-copper",
    ],
)
def test_strong_passphrases_and_random_passwords(strong_pwd: str):
    res = analyze_password(strong_pwd)
    assert res["strength_level"] == "Strong", f"Expected Strong for {strong_pwd}, got {res}"
    assert res["score"] >= 70


def test_unicode_and_spaces_handled_safely():
    res = analyze_password("pässwörd café lumière 94!")
    assert res["has_unicode"] is True
    assert res["has_spaces"] is True
    assert res["length"] == len("pässwörd café lumière 94!")


def test_policy_matrix_present():
    res = analyze_password("Cedar!Harbor7_Lantern-Drift")
    standards = {p["standard"] for p in res["policies"]}
    assert {"NIST SP 800-63B", "OWASP ASVS L2", "Enterprise Legacy", "PCI-DSS 4.0"}.issubset(
        standards
    )
    assert all(p["passed"] for p in res["policies"])


def test_password_generator_security_and_strength():
    pwd = generate_password(length=24, exclude_ambiguous=True)
    assert len(pwd) == 24
    assert not any(c in "0O1lI|`'\"" for c in pwd)
    assert analyze_password(pwd)["strength_level"] == "Strong"


def test_passphrase_generator_structure_and_strength():
    phrase = generate_passphrase(word_count=5, separator="-", capitalize=True, include_number=True)
    parts = phrase.split("-")
    assert len(parts) == 5
    assert analyze_password(phrase)["strength_level"] == "Strong"
