# CipherForge — Password Strength Checker

![Python](https://img.shields.io/badge/Python-3.12-e08b3e?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-251f19?style=flat-square&logo=flask&logoColor=f0c46c)
![SQLite](https://img.shields.io/badge/Database-SQLite-3c3228?style=flat-square&logo=sqlite&logoColor=f6efe6)
![Tests](https://img.shields.io/badge/pytest-36%20passing-6fcf97?style=flat-square)

**CipherForge** is a privacy-first cybersecurity web application built to evaluate password resilience, explain predictable attack patterns, and promote strong authentication habits.

It runs **100% locally in the browser by default** (zero-knowledge mode) and provides an optional **Python + `zxcvbn` Hybrid API** that never logs, stores, or echoes raw passwords.

---

## Key Features

- **Dual Evaluation Modes**
  - **Browser (Zero-Knowledge, Default):** Real-time client-side analysis in JavaScript with zero network transmission.
  - **Python Hybrid API (`POST /analyze`):** Combines `zxcvbn`, regular-expression rules, l33tspeak normalization, and SHA-256 blocklist lookup.
- **Interactive Evaluation Interface**
  - Password input field with **Show / Hide**, **Clear**, and **Analyze Password** controls (plus live feedback and `Enter` key submission).
  - Visual strength meter classifying passwords into **Weak**, **Medium**, or **Strong** with a 0–100 score and effective entropy (bits).
- **Comprehensive Password Analysis**
  - Length and character diversity checks (uppercase, lowercase, numbers, special characters, spaces, and Unicode).
  - Known weak/common password screening backed by a seeded SHA-256 blocklist.
  - Predictable pattern detection: repeated characters/chunks, ascending/descending sequences, forward & reverse keyboard walks, calendar years/dates, `Word + Symbol + Digits` templates, l33tspeak mutations, and optional personal-context tokens (name, email/username, birth year).
- **Risk Intelligence & Compliance**
  - Four-tier estimated crack-time table (throttled online, unthrottled online, slow offline hashing, fast offline GPU hashing).
  - Multi-standard policy compliance matrix: **NIST SP 800-63B**, **OWASP ASVS L2**, **Enterprise Legacy**, and **PCI-DSS 4.0**.
  - Prioritized, actionable remediation suggestions tailored to each detected weakness.
- **Optional Breach Check (HIBP k-Anonymity)**
  - Computes SHA-1 locally in the browser and transmits only the **first 5 hex characters** to query the Have I Been Pwned range API safely.
- **Built-in CSPRNG Generator**
  - Generates cryptographically secure random passwords and Diceware-style passphrases using Web Crypto (`crypto.getRandomValues`) on the client or Python `secrets` via `/api/generate`.
- **Anonymized Security Dashboard & Themes**
  - Optional SQLite session history tracking non-sensitive metrics only (no password column exists).
  - Switchable **Obsidian Copper & Sage** (dark) and **Warm Sand & Terracotta** (light) themes.

---

## Technology Stack

| Layer | Technology |
| --- | --- |
| Language | Python 3.12 |
| Backend | Flask, Flask-SQLAlchemy |
| Password Analysis | Python `re`, `zxcvbn`, custom entropy & pattern engine |
| Frontend | HTML5 (Jinja2), CSS3 (custom properties), Vanilla JavaScript |
| Database | SQLite (metadata & SHA-256 blocklist digests only) |
| Testing & CI | `pytest`, GitHub Actions |
| Production Server | Gunicorn |

---

## Project Structure

```text
.
├── analyzer/
│   ├── __init__.py
│   ├── password_checker.py     # Hybrid scoring, entropy, policies & generators
│   ├── pattern_detector.py     # Sequences, keyboard walks, repetition & l33tspeak
│   └── suggestions.py          # Prioritized improvement guidance
├── benchmarks/
│   ├── benchmark_comparison.py # 60-password engine comparison script
│   └── stress_benchmark.py     # 500-password holdout evaluation script
├── data/
│   └── common_passwords.txt    # Weak/common password seed list
├── database/
│   ├── __init__.py
│   └── models.py               # CommonPassword, AnalysisHistory, ApplicationSettings
├── static/
│   ├── css/style.css           # Dark & Light theme design system
│   └── js/
│       ├── analyzer_engine.js  # Zero-knowledge client-side engine
│       └── script.js           # UI controller, HIBP check & generator
├── templates/
│   ├── base.html
│   ├── index.html              # Main Password Evaluator
│   ├── compare.html            # Engine comparison & benchmarks
│   ├── history.html            # Anonymized analytics dashboard
│   ├── about.html              # Architecture & security overview
│   └── settings.html           # Theme & feature preferences
├── tests/
│   ├── conftest.py
│   ├── test_api_and_security.py
│   ├── test_password_checker.py
│   └── test_patterns.py
├── .github/workflows/ci.yml    # Automated pytest CI workflow
├── app.py                      # Flask application factory & routes
├── config.py                   # Security & environment configuration
├── Procfile                    # WSGI startup command
└── requirements.txt
```

---

## Getting Started

### Prerequisites
- Python **3.10+** (tested on Python `3.12.10`)
- `pip`

### Installation & Local Run

```bash
# Clone the repository
git clone https://github.com/PranavHGI/CipherForge-password_Checker.git
cd CipherForge-password_Checker

# Create and activate a virtual environment
python -m venv venv
# Windows (PowerShell)
.\venv\Scripts\Activate.ps1
# macOS / Linux
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Start the application
python app.py
```

Visit `http://127.0.0.1:5000` in your browser.

### Environment Variables (Optional)

| Variable | Description | Default |
| --- | --- | --- |
| `SECRET_KEY` | Flask session signing key | Random ephemeral hex |
| `DATABASE_URL` | SQLAlchemy database URI | `sqlite:///instance/database.db` |
| `FLASK_ENV` | Set to `production` to enforce `Secure` session cookies | Unset (development) |

---

## API Endpoints

| Route | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Main password evaluator interface |
| `/compare` | `GET` | Feature matrix and benchmark results view |
| `/history` | `GET` | Anonymized session security dashboard |
| `/about` | `GET` | Architecture, schema, and security controls |
| `/settings` | `GET`, `POST` | Per-session preferences (CSRF-protected) |
| `/analyze` | `POST` | Optional server-side analysis (never logs/stores/echoes passwords) |
| `/api/history/metadata` | `POST` | Saves non-sensitive metrics only (rejects raw `password` field) |
| `/api/history/clear` | `POST` | Clears anonymous records for the current session |
| `/api/generate` | `POST` | Generates a random password or passphrase using `secrets` |
| `/api/benchmark` | `GET` | Returns generated benchmark JSON if present |

---

## Privacy & Security Architecture

- **Zero Password Persistence:** `analysis_history` stores only length, boolean character flags, score, entropy, strength label, and timestamp.
- **No Sensitive Caching:** `/analyze` and `/api/*` responses include `Cache-Control: no-store, max-age=0`.
- **Hardened HTTP Headers:** Enforces `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.
- **Cookie & CSRF Protection:** Uses `HttpOnly` and `SameSite=Lax` session cookies, plus constant-time CSRF verification (`secrets.compare_digest`) on settings updates.
- **Indicative Scoring Disclaimer:** Strength scores and crack-time estimates are educational approximations—always use unique passwords with a password manager and enable MFA/2FA.

---

## Running Tests & Benchmarks

```bash
# Run the automated test suite (36 tests)
pytest -v

# Run engine comparison benchmarks
python benchmarks/benchmark_comparison.py
python benchmarks/stress_benchmark.py
```

---

## Production Serving

For WSGI deployment on any Linux host:

```bash
gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4
```

*(A single worker with 4 threads prevents SQLite cold-start lock contention when initializing and seeding tables.)*
