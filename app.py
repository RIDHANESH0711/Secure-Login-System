import os
import re
import sqlite3
from datetime import datetime, timezone
from functools import wraps

import pyotp
from flask import Flask, flash, redirect, render_template, request, session, url_for, abort
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-this-secret-key"),
        DATABASE=os.path.join(BASE_DIR, "instance", "secure_login.db"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=1800,
        WTF_CSRF_TIME_LIMIT=3600,
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    bcrypt = Bcrypt(app)
    CSRFProtect(app)
    limiter = Limiter(get_remote_address, app=app, default_limits=[])

    class ClosingConnection(sqlite3.Connection):
        def __exit__(self, exc_type, exc_value, traceback):
            try:
                return super().__exit__(exc_type, exc_value, traceback)
            finally:
                self.close()

    def connect_db():
        db = sqlite3.connect(app.config["DATABASE"], factory=ClosingConnection)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def init_db():
        with connect_db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                totp_secret TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )""")

    app.extensions["connect_db"] = connect_db
    app.extensions["init_db"] = init_db
    init_db()

    def valid_password(password):
        return (len(password) >= 10 and len(password) <= 72
                and re.search(r"[A-Z]", password)
                and re.search(r"[a-z]", password)
                and re.search(r"\d", password)
                and re.search(r"[^A-Za-z0-9]", password))

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                flash("Please log in to continue.", "info")
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def current_user():
        user_id = session.get("user_id")
        if not user_id:
            return None
        with connect_db() as db:
            return db.execute("SELECT id, username, email, totp_enabled, created_at FROM users WHERE id = ?", (user_id,)).fetchone()

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:"
        return response

    @app.get("/")
    def index():
        return redirect(url_for("dashboard" if session.get("user_id") else "login"))

    @app.route("/register", methods=["GET", "POST"])
    @limiter.limit("5 per minute", methods=["POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirm = request.form.get("confirm_password", "")
            errors = []
            if not re.fullmatch(r"[A-Za-z0-9_]{3,24}", username):
                errors.append("Username must be 3–24 characters (letters, numbers, underscore).")
            if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
                errors.append("Enter a valid email address.")
            if not valid_password(password):
                errors.append("Password must be 10–72 characters and include uppercase, lowercase, number and symbol.")
            if password != confirm:
                errors.append("Passwords do not match.")
            if errors:
                for error in errors:
                    flash(error, "error")
                return render_template("register.html", username=username, email=email), 400
            password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
            try:
                with connect_db() as db:
                    db.execute("INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                               (username, email, password_hash, datetime.now(timezone.utc).isoformat()))
            except sqlite3.IntegrityError:
                flash("That username or email is already registered.", "error")
                return render_template("register.html", username=username, email=email), 409
            flash("Account created. You can now log in.", "success")
            return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("10 per minute", methods=["POST"])
    def login():
        if request.method == "POST":
            identifier = request.form.get("identifier", "").strip()
            password = request.form.get("password", "")
            with connect_db() as db:
                user = db.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE", (identifier, identifier)).fetchone()
            if len(password.encode("utf-8")) > 72 or not user or not bcrypt.check_password_hash(user["password_hash"], password):
                flash("Invalid username/email or password.", "error")
                return render_template("login.html", identifier=identifier), 401
            session.clear()
            if user["totp_enabled"]:
                session["pending_2fa_user_id"] = user["id"]
                session.permanent = True
                return redirect(url_for("verify_2fa"))
            session["user_id"] = user["id"]
            session.permanent = True
            flash("Welcome back! You are now logged in.", "success")
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    @app.route("/verify-2fa", methods=["GET", "POST"])
    @limiter.limit("8 per minute", methods=["POST"])
    def verify_2fa():
        pending_id = session.get("pending_2fa_user_id")
        if not pending_id:
            return redirect(url_for("login"))
        if request.method == "POST":
            token = request.form.get("token", "").strip().replace(" ", "")
            with connect_db() as db:
                user = db.execute("SELECT id, totp_secret FROM users WHERE id = ? AND totp_enabled = 1", (pending_id,)).fetchone()
            if user and pyotp.TOTP(user["totp_secret"]).verify(token, valid_window=1):
                session.clear()
                session["user_id"] = user["id"]
                session.permanent = True
                flash("Two-factor verification successful.", "success")
                return redirect(url_for("dashboard"))
            flash("Invalid verification code. Try again.", "error")
            return render_template("verify_2fa.html"), 401
        return render_template("verify_2fa.html")

    @app.get("/dashboard")
    @login_required
    def dashboard():
        return render_template("dashboard.html", user=current_user())

    @app.route("/security/2fa", methods=["GET", "POST"])
    @login_required
    def setup_2fa():
        user = current_user()
        if request.method == "POST":
            action = request.form.get("action")
            with connect_db() as db:
                row = db.execute("SELECT totp_secret, totp_enabled FROM users WHERE id = ?", (user["id"],)).fetchone()
                if action == "start" and not row["totp_enabled"]:
                    secret = pyotp.random_base32()
                    db.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (secret, user["id"]))
                    flash("Authenticator secret generated. Add it to your authenticator app, then verify the code.", "info")
                elif action == "confirm":
                    code = request.form.get("token", "").strip().replace(" ", "")
                    if row["totp_secret"] and pyotp.TOTP(row["totp_secret"]).verify(code, valid_window=1):
                        db.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (user["id"],))
                        flash("Two-factor authentication is now enabled.", "success")
                    else:
                        flash("Code could not be verified. Check your authenticator app.", "error")
                elif action == "disable":
                    db.execute("UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?", (user["id"],))
                    flash("Two-factor authentication disabled.", "info")
            return redirect(url_for("setup_2fa"))
        with connect_db() as db:
            row = db.execute("SELECT totp_secret, totp_enabled FROM users WHERE id = ?", (user["id"],)).fetchone()
        secret = row["totp_secret"] if row["totp_secret"] and not row["totp_enabled"] else None
        uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name="Secure Login System") if secret else None
        return render_template("security.html", enabled=bool(row["totp_enabled"]), secret=secret, uri=uri)

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        flash("You have been logged out securely.", "success")
        return redirect(url_for("login"))

    @app.errorhandler(413)
    def too_large(_error):
        return "Request too large.", 413

    return app


app = create_app()

if __name__ == "__main__":
    # For local development only. Use a production WSGI server for deployment.
    app.run(host="127.0.0.1", port=5000, debug=False)
