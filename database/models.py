"""SQLAlchemy models for non-sensitive password analysis metadata.

SECURITY GUARANTEE:
No plaintext password, reversible encrypted password, or user password hash is
EVER stored in any table. `CommonPassword` stores SHA-256 digests solely for
blocklist entry indexing (not for credential storage).
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CommonPassword(db.Model):
    """Known common/predictable blocklist entries represented as SHA-256 digests."""

    __tablename__ = "common_passwords"

    id = db.Column(db.Integer, primary_key=True)
    password_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    category = db.Column(db.String(50), nullable=False, default="Common")
    risk_level = db.Column(db.String(20), nullable=False, default="High")
    source = db.Column(db.String(255), nullable=False, default="Common-Weak-List")
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "category": self.category,
            "risk_level": self.risk_level,
            "source": self.source,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class AnalysisHistory(db.Model):
    """Non-sensitive analysis metadata ONLY. Never add a password column."""

    __tablename__ = "analysis_history"

    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(100), nullable=False, index=True)
    password_length = db.Column(db.Integer, nullable=False)
    has_uppercase = db.Column(db.Boolean, nullable=False, default=False)
    has_lowercase = db.Column(db.Boolean, nullable=False, default=False)
    has_number = db.Column(db.Boolean, nullable=False, default=False)
    has_special_char = db.Column(db.Boolean, nullable=False, default=False)
    is_common = db.Column(db.Boolean, nullable=False, default=False)
    has_pattern = db.Column(db.Boolean, nullable=False, default=False)
    score = db.Column(db.Integer, nullable=False, default=0)
    entropy_bits = db.Column(db.Float, nullable=False, default=0.0)
    strength_level = db.Column(db.String(20), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "password_length": self.password_length,
            "has_uppercase": self.has_uppercase,
            "has_lowercase": self.has_lowercase,
            "has_number": self.has_number,
            "has_special_char": self.has_special_char,
            "is_common": self.is_common,
            "has_pattern": self.has_pattern,
            "score": self.score,
            "entropy_bits": round(self.entropy_bits, 1),
            "strength_level": self.strength_level,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ApplicationSettings(db.Model):
    """Anonymous per-session UI and feature preferences."""

    __tablename__ = "application_settings"

    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(100), unique=True, nullable=False, index=True)
    theme = db.Column(db.String(20), nullable=False, default="Dark")
    show_suggestions = db.Column(db.Boolean, nullable=False, default=True)
    enable_password_generator = db.Column(db.Boolean, nullable=False, default=True)
    save_anonymous_history = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = db.Column(
        db.DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    def to_dict(self) -> dict[str, object]:
        return {
            "theme": self.theme,
            "show_suggestions": self.show_suggestions,
            "enable_password_generator": self.enable_password_generator,
            "save_anonymous_history": self.save_anonymous_history,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


def seed_common_passwords(filepath: Path) -> int:
    """Idempotently load common password SHA-256 digests into SQLite."""
    if not filepath.exists():
        return 0

    existing = {row[0] for row in db.session.query(CommonPassword.password_hash).all()}
    added = 0
    seen_in_file: set[str] = set()

    for raw_line in filepath.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        pwd = parts[0].strip().lower()
        if not pwd:
            continue
        category = parts[1].strip() if len(parts) > 1 else "Common"
        risk_level = parts[2].strip() if len(parts) > 2 else "High"
        source = parts[3].strip() if len(parts) > 3 else "Common-Weak-List"

        digest = hashlib.sha256(pwd.encode("utf-8")).hexdigest()
        if digest in existing or digest in seen_in_file:
            continue

        seen_in_file.add(digest)
        db.session.add(
            CommonPassword(
                password_hash=digest,
                category=category[:50],
                risk_level=risk_level[:20],
                source=source[:255],
            )
        )
        added += 1

    if added:
        db.session.commit()
    return added
