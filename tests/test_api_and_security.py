"""Integration and security tests for Flask routes, headers, and privacy guarantees."""

from __future__ import annotations

import pytest

from app import create_app
from config import TestConfig
from database.models import AnalysisHistory, db


@pytest.fixture()
def client():
    app = create_app(TestConfig)
    with app.app_context():
        yield app.test_client()
        db.session.remove()
        db.drop_all()


@pytest.mark.parametrize("path", ["/", "/compare", "/history", "/about", "/settings"])
def test_pages_render_and_include_security_headers(client, path: str):
    resp = client.get(path)
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")


def test_analyze_endpoint_no_store_and_never_persists_password(client):
    secret_candidate = "MyUniqueTestSecret!942"
    resp = client.post(
        "/analyze",
        json={"password": secret_candidate, "save_metadata": True},
    )
    assert resp.status_code == 200
    assert "no-store" in resp.headers.get("Cache-Control", "")
    data = resp.get_json()
    assert data["strength_level"] in {"Weak", "Medium", "Strong"}

    # Ensure raw password is NOT echoed in JSON and NOT stored in DB columns
    assert secret_candidate not in resp.get_data(as_text=True)
    row = AnalysisHistory.query.first()
    assert row is not None
    assert not hasattr(row, "password")
    assert row.password_length == len(secret_candidate)


def test_metadata_endpoint_rejects_raw_password(client):
    resp = client.post(
        "/api/history/metadata",
        json={"password": "should-be-rejected", "password_length": 18, "strength_level": "Strong"},
    )
    assert resp.status_code == 400


def test_settings_csrf_protection(client):
    resp = client.post("/settings", data={"theme": "Light"})
    assert resp.status_code == 403

    # Fetch CSRF token from session via GET /settings
    page = client.get("/settings").get_data(as_text=True)
    marker = 'name="csrf_token" value="'
    start = page.index(marker) + len(marker)
    token = page[start : page.index('"', start)]

    ok = client.post(
        "/settings",
        data={
            "csrf_token": token,
            "theme": "Light",
            "show_suggestions": "true",
            "enable_password_generator": "true",
        },
    )
    assert ok.status_code == 200


def test_generate_and_history_clear_endpoints(client):
    g1 = client.post("/api/generate", json={"mode": "random", "length": 20})
    assert g1.status_code == 200
    assert len(g1.get_json()["value"]) == 20

    g2 = client.post("/api/generate", json={"mode": "passphrase", "word_count": 4})
    assert g2.status_code == 200
    assert len(g2.get_json()["value"].split("-")) == 4

    client.post("/analyze", json={"password": "Cedar!Harbor7_Lantern-Drift", "save_metadata": True})
    assert AnalysisHistory.query.count() == 1
    cleared = client.post("/api/history/clear")
    assert cleared.status_code == 200
    assert AnalysisHistory.query.count() == 0
