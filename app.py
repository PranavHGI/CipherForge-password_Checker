"""CipherForge Password Strength Checker — Flask Application.

PRIVACY & SECURITY ARCHITECTURE:
- Default password evaluation runs 100% client-side in JavaScript (zero-knowledge).
- The optional POST /analyze endpoint NEVER logs, stores, or echoes raw passwords.
- SQLite stores ONLY non-sensitive metadata (`analysis_history` has no password column).
- Strict HTTP security headers and Cache-Control: no-store on sensitive endpoints.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from flask import (
    Flask,
    jsonify,
    make_response,
    render_template,
    request,
    session,
)
from sqlalchemy import func

from analyzer.password_checker import (
    analyze_password,
    generate_passphrase,
    generate_password,
)
from config import Config
from database.models import (
    AnalysisHistory,
    ApplicationSettings,
    CommonPassword,
    db,
    seed_common_passwords,
)

BENCHMARK_RESULTS_PATH = Path(__file__).resolve().parent / "benchmarks" / "stress_benchmark_results.json"


def _get_or_create_session_id() -> str:
    sid = session.get("anon_sid")
    if not sid:
        sid = secrets.token_hex(16)
        session["anon_sid"] = sid
    return sid


def _get_or_create_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(24)
        session["csrf_token"] = token
    return token


def _get_or_create_settings(sid: str) -> ApplicationSettings:
    settings = ApplicationSettings.query.filter_by(session_id=sid).first()
    if settings is None:
        settings = ApplicationSettings(
            session_id=sid,
            theme="Dark",
            show_suggestions=True,
            enable_password_generator=True,
            save_anonymous_history=False,
        )
        db.session.add(settings)
        db.session.commit()
    return settings


def _load_benchmark_data() -> dict | None:
    if BENCHMARK_RESULTS_PATH.exists():
        try:
            return json.loads(BENCHMARK_RESULTS_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
    return None


def create_app(config_class: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)

    with app.app_context():
        db.create_all()
        seed_common_passwords(app.config["COMMON_PASSWORDS_PATH"])

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "connect-src 'self' https://api.pwnedpasswords.com; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'"
            ),
        )
        if request.path.startswith("/analyze") or request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    @app.context_processor
    def inject_globals():
        sid = _get_or_create_session_id()
        settings = _get_or_create_settings(sid)
        blocklist_count = db.session.query(func.count(CommonPassword.id)).scalar() or 0
        return {
            "app_settings": settings,
            "csrf_token": _get_or_create_csrf_token(),
            "blocklist_count": blocklist_count,
        }

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/compare")
    def compare():
        benchmark = _load_benchmark_data()
        return render_template("compare.html", benchmark=benchmark)

    @app.route("/history")
    def history():
        sid = _get_or_create_session_id()
        records = (
            AnalysisHistory.query.filter_by(session_id=sid)
            .order_by(AnalysisHistory.created_at.desc())
            .limit(50)
            .all()
        )
        total = len(records)
        counts = {"Weak": 0, "Medium": 0, "Strong": 0}
        avg_length = 0.0
        avg_score = 0.0
        common_hits = 0
        pattern_hits = 0
        if total:
            for r in records:
                counts[r.strength_level] = counts.get(r.strength_level, 0) + 1
                avg_length += r.password_length
                avg_score += r.score
                if r.is_common:
                    common_hits += 1
                if r.has_pattern:
                    pattern_hits += 1
            avg_length = round(avg_length / total, 1)
            avg_score = round(avg_score / total, 1)

        summary = {
            "total": total,
            "counts": counts,
            "avg_length": avg_length,
            "avg_score": avg_score,
            "common_hits": common_hits,
            "pattern_hits": pattern_hits,
        }
        return render_template("history.html", records=records, summary=summary)

    @app.route("/about")
    def about():
        return render_template("about.html")

    @app.route("/settings", methods=["GET", "POST"])
    def settings():
        sid = _get_or_create_session_id()
        user_settings = _get_or_create_settings(sid)

        if request.method == "POST":
            payload = request.get_json(silent=True) if request.is_json else request.form
            provided_csrf = (
                request.headers.get("X-CSRF-Token")
                or (payload.get("csrf_token") if payload else "")
            )
            if not provided_csrf or not secrets.compare_digest(
                str(provided_csrf), _get_or_create_csrf_token()
            ):
                return jsonify({"error": "Invalid CSRF token."}), 403

            theme = str(payload.get("theme", user_settings.theme)).capitalize()
            if theme not in {"Light", "Dark"}:
                theme = "Dark"
            user_settings.theme = theme

            def to_bool(val, default=False):
                if val is None:
                    return default
                if isinstance(val, bool):
                    return val
                return str(val).lower() in {"1", "true", "on", "yes"}

            user_settings.show_suggestions = to_bool(
                payload.get("show_suggestions"), False
            )
            user_settings.enable_password_generator = to_bool(
                payload.get("enable_password_generator"), False
            )
            user_settings.save_anonymous_history = to_bool(
                payload.get("save_anonymous_history"), False
            )
            db.session.commit()

            if request.is_json:
                return jsonify({"status": "saved", "settings": user_settings.to_dict()})
            return render_template("settings.html", saved=True)

        return render_template("settings.html", saved=False)

    @app.route("/analyze", methods=["POST"])
    def analyze():
        """Optional server-side analysis endpoint.

        NEVER logs, stores, or echoes the raw password.
        """
        data = request.get_json(silent=True) or {}
        raw_password = data.get("password", "")
        if not isinstance(raw_password, str):
            return jsonify({"error": "Invalid input format."}), 400

        personal_raw = data.get("personal_info", [])
        personal_info: list[str] = []
        if isinstance(personal_raw, list):
            personal_info = [str(item)[:64] for item in personal_raw[:8] if item]

        # Pull blocklist hashes from SQLite so DB entries are honored dynamically
        db_hashes = {
            row[0] for row in db.session.query(CommonPassword.password_hash).all()
        }
        result = analyze_password(
            raw_password,
            personal_info=personal_info,
            blocklist_hashes=db_hashes,
            max_length=app.config["MAX_PASSWORD_LENGTH"],
        )

        # Save metadata ONLY if user opted in and password is non-empty
        sid = _get_or_create_session_id()
        user_settings = _get_or_create_settings(sid)
        save_meta = bool(data.get("save_metadata")) or user_settings.save_anonymous_history
        if save_meta and not result["empty"]:
            db.session.add(
                AnalysisHistory(
                    session_id=sid,
                    password_length=result["length"],
                    has_uppercase=result["has_uppercase"],
                    has_lowercase=result["has_lowercase"],
                    has_number=result["has_number"],
                    has_special_char=result["has_special_char"],
                    is_common=result["is_common"],
                    has_pattern=result["has_pattern"],
                    score=result["score"],
                    entropy_bits=result["effective_entropy_bits"],
                    strength_level=result["strength_level"],
                )
            )
            db.session.commit()

        return make_response(jsonify(result), 200)

    @app.route("/api/history/metadata", methods=["POST"])
    def record_metadata():
        """Record ONLY non-sensitive metrics sent by the client-side engine."""
        data = request.get_json(silent=True) or {}
        if "password" in data:
            return jsonify({"error": "Raw passwords are not accepted on this endpoint."}), 400

        strength_level = str(data.get("strength_level", "Weak"))
        if strength_level not in {"Weak", "Medium", "Strong"}:
            return jsonify({"error": "Invalid strength level."}), 400

        length = int(data.get("password_length", 0))
        if length <= 0 or length > app.config["MAX_PASSWORD_LENGTH"]:
            return jsonify({"error": "Invalid password length."}), 400

        sid = _get_or_create_session_id()
        score = max(0, min(100, int(data.get("score", 0))))
        entropy_bits = max(0.0, min(1000.0, float(data.get("entropy_bits", 0.0))))

        record = AnalysisHistory(
            session_id=sid,
            password_length=length,
            has_uppercase=bool(data.get("has_uppercase", False)),
            has_lowercase=bool(data.get("has_lowercase", False)),
            has_number=bool(data.get("has_number", False)),
            has_special_char=bool(data.get("has_special_char", False)),
            is_common=bool(data.get("is_common", False)),
            has_pattern=bool(data.get("has_pattern", False)),
            score=score,
            entropy_bits=entropy_bits,
            strength_level=strength_level,
        )
        db.session.add(record)
        db.session.commit()
        return jsonify({"status": "recorded", "id": record.id}), 201

    @app.route("/api/history/clear", methods=["POST"])
    def clear_history():
        sid = _get_or_create_session_id()
        deleted = AnalysisHistory.query.filter_by(session_id=sid).delete()
        db.session.commit()
        return jsonify({"status": "cleared", "deleted": deleted})

    @app.route("/api/generate", methods=["POST"])
    def api_generate():
        data = request.get_json(silent=True) or {}
        mode = str(data.get("mode", "random"))
        if mode == "passphrase":
            value = generate_passphrase(
                word_count=int(data.get("word_count", 4)),
                separator=str(data.get("separator", "-")),
                capitalize=bool(data.get("capitalize", True)),
                include_number=bool(data.get("include_number", True)),
            )
        else:
            value = generate_password(
                length=int(data.get("length", 20)),
                use_upper=bool(data.get("use_upper", True)),
                use_lower=bool(data.get("use_lower", True)),
                use_digits=bool(data.get("use_digits", True)),
                use_symbols=bool(data.get("use_symbols", True)),
                exclude_ambiguous=bool(data.get("exclude_ambiguous", False)),
            )
        return jsonify({"value": value, "mode": mode})

    @app.route("/api/benchmark")
    def api_benchmark():
        data = _load_benchmark_data()
        if not data:
            return jsonify({"error": "Benchmark has not been run yet."}), 404
        return jsonify(data)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
