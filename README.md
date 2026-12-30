# SecureGate — Secure Login System

A responsive Flask authentication web application built for a secure-login assignment. It includes account registration, bcrypt password hashing, server-side validation, parameterized SQLite queries, CSRF protection, rate limiting, secure session settings, logout, security headers, and optional authenticator-app TOTP two-factor authentication.

## Features

- Register with a unique username and email address.
- Passwords are stored as bcrypt hashes (never plaintext). Password policy: 10–72 characters with uppercase, lowercase, number, and symbol.
- Sign in with username or email.
- Parameterized SQL queries to prevent SQL injection.
- CSRF protection on all state-changing forms.
- Rate limits on registration, login, and 2FA verification.
- HTTP-only, SameSite=Lax session cookies; 30-minute session lifetime.
- Protected dashboard and POST-only logout.
- Optional TOTP 2FA with authenticator apps.
- Security response headers and responsive UI.

## Requirements

- Python 3.10 or newer
- pip

## Setup (Windows CMD)

```cmd
cd Secure-Login-System
python -m venv venv
venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run locally

```cmd
python app.py
```

Open http://127.0.0.1:5000 in your browser. The SQLite database is automatically created at `instance/secure_login.db` on first run.

## First-time use

1. Select **Create an account** and register using a strong password.
2. Sign in using your username or email.
3. From the dashboard, select **Manage two-factor authentication** to optionally enable 2FA.
4. Add the displayed secret to an authenticator app, enter its current six-digit code, and confirm.
5. Log out and sign in again to verify the 2FA challenge.

The secret is displayed once during setup and should be kept private. This demo uses manual secret entry rather than displaying a QR code.

## Run automated tests

```cmd
python -m pytest -q
```

The test suite checks registration, bcrypt hashing, login, invalid credentials, password policy, duplicate accounts, protected routes, logout, 2FA, and security headers.

## Production security notes

This project is a learning/demo implementation, not a complete production identity platform. Before public deployment:

- Set a unique, random `SECRET_KEY` in the environment; never use the development fallback.
- Serve only over HTTPS and set `COOKIE_SECURE=1`.
- Use a production WSGI server (for example, Waitress on Windows or Gunicorn on Linux), not Flask's development server.
- Add account recovery, verified email, backup codes, audit logging, monitoring, and a stronger abuse-control strategy before handling real users.
- Protect and back up the SQLite database and TOTP secrets; consider encrypting secrets at rest.

## Project structure

```text
Secure-Login-System/
├── app.py
├── requirements.txt
├── README.md
├── .env.example
├── .gitignore
├── instance/                 # created automatically; ignored by Git
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── security.html
│   └── verify_2fa.html
├── static/
│   ├── css/style.css
│   └── js/script.js
└── tests/test_app.py
```

## Security implementation summary

| Requirement | Implementation |
|---|---|
| Password hashing | Flask-Bcrypt (bcrypt) |
| SQL injection protection | SQLite parameter placeholders (`?`) |
| Input validation | Server-side username, email, and password validation |
| CSRF | Flask-WTF CSRFProtect |
| Session management | Flask signed session cookie, HTTP-only, SameSite=Lax, 30-minute lifetime |
| Login/logout | Protected dashboard; POST-only CSRF-protected logout |
| Brute-force mitigation | Flask-Limiter route limits (in-memory default storage for local demo) |
| Optional 2FA | TOTP using PyOTP and a compatible authenticator app |
| Browser security headers | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
