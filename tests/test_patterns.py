"""Unit tests for predictable pattern detection."""

from __future__ import annotations

from analyzer.pattern_detector import detect_patterns, normalize_leetspeak


def test_leetspeak_normalizer():
    assert normalize_leetspeak("P@ssw0rd!") == "passwordi"
    assert normalize_leetspeak("Adm1n$") == "admins"


def test_repeated_characters_and_chunks():
    r1 = detect_patterns("aaaa1111")
    assert r1["has_pattern"] is True
    assert any(i["code"] == "repeated_chars" for i in r1["issues"])

    r2 = detect_patterns("AbcAbc123!")
    assert any(i["code"] == "repeated_pattern" for i in r2["issues"])


def test_sequential_ascending_and_descending():
    r1 = detect_patterns("Abc12345!")
    assert any(i["code"] == "sequential_pattern" for i in r1["issues"])

    r2 = detect_patterns("987654321aA!")
    assert any(i["code"] == "sequential_pattern" for i in r2["issues"])


def test_keyboard_walks_forward_and_reverse():
    assert any(i["code"] == "keyboard_walk" for i in detect_patterns("Qwerty!23")["issues"])
    assert any(i["code"] == "keyboard_walk" for i in detect_patterns("1qaz2wsx!A")["issues"])
    assert any(i["code"] == "keyboard_walk" for i in detect_patterns("ytrewq!99")["issues"])


def test_predictable_suffix_and_year():
    res = detect_patterns("Rahul@2025")
    codes = {i["code"] for i in res["issues"]}
    assert "predictable_suffix" in codes
    assert "year_pattern" in codes


def test_clean_passphrase_has_no_high_severity_issues():
    res = detect_patterns("velvet-compass-ripple-47-summit")
    high_issues = [i for i in res["issues"] if i["severity"] == "high"]
    assert high_issues == []
