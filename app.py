"""
Secure Login System (Flask)
---------------------------
Security features:
  - Passwords hashed with bcrypt (salted, slow hash)
  - Parameterized SQL queries (prevents SQL injection)
  - Server-side input validation (username, email, password policy)
  - CSRF protection on every form (Flask-WTF)
  - Secure session handling (HttpOnly, SameSite, timeout, session reset on login)
  - Account lockout after repeated failed logins
  - Generic login errors + constant-time check for unknown users
  - Security headers (CSP, X-Frame-Options, etc.)
"""

import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
from flask import (Flask, flash, g, redirect, render_template, request,
                   session, url_for)
from flask_wtf.csrf import CSRFProtect

# ---------------- Configuration ----------------
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
BCRYPT_ROUNDS = 12
DB_PATH = os.environ.get("DB_PATH", "users.db")

app = Flask(__name__)
app.config.update(
    # Set SECRET_KEY in the environment for real use; a random one is used otherwise
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,      # JavaScript cannot read the cookie
    SESSION_COOKIE_SAMESITE="Lax",     # helps against CSRF
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",  # set to 1 behind HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),  # idle/absolute timeout
)
csrf = CSRFProtect(app)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Used to keep timing similar when the username does not exist
DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(rounds=BCRYPT_ROUNDS))


# ---------------- Database ----------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash BLOB NOT NULL,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                created_at TEXT NOT NULL
            )"""
        )


init_db()


# ---------------- Helpers ----------------
def password_errors(password):
    errors = []
    if len(password) < 8:
        errors.append("Password must be at least 8 characters.")
    if len(password) > 64:
        errors.append("Password must be at most 64 characters.")
    if not re.search(r"[a-z]", password):
        errors.append("Password needs a lowercase letter.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password needs an uppercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password needs a digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password needs a special character.")
    return errors


def hash_password(password):
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=BCRYPT_ROUNDS))


def check_password(password, hashed):
    # bcrypt only uses the first 72 bytes; length is capped at 64 characters on signup
    return bcrypt.checkpw(password.encode("utf-8")[:72], hashed)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.after_request
def set_security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------- Routes ----------------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if "user_id" in session else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        errors = []
        if not USERNAME_RE.match(username):
            errors.append("Username must be 3-20 characters: letters, numbers, underscore.")
        if len(email) > 254 or not EMAIL_RE.match(email):
            errors.append("Enter a valid email address.")
        errors += password_errors(password)
        if password != confirm:
            errors.append("Passwords do not match.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html", username=username, email=email), 400

        try:
            db = get_db()
            db.execute(
                "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (username, email, hash_password(password), datetime.now(timezone.utc).isoformat()),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("That username or email is already in use.", "error")
            return render_template("register.html", username=username, email=email), 409

        flash("Account created. You can log in now.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        generic_error = "Invalid username or password."

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user is None:
            check_password(password, DUMMY_HASH)  # keep response time similar
            flash(generic_error, "error")
            return render_template("login.html"), 401

        now = datetime.now(timezone.utc)
        if user["locked_until"] and datetime.fromisoformat(user["locked_until"]) > now:
            flash("Account temporarily locked after too many failed attempts. Try again later.", "error")
            return render_template("login.html"), 429

        if check_password(password, user["password_hash"]):
            db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (user["id"],))
            db.commit()
            session.clear()                      # prevents session fixation
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session.permanent = True
            return redirect(url_for("dashboard"))

        attempts = user["failed_attempts"] + 1
        locked_until = None
        if attempts >= MAX_FAILED_ATTEMPTS:
            locked_until = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
            attempts = 0
        db.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                   (attempts, locked_until, user["id"]))
        db.commit()
        flash(generic_error, "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", username=session["username"])


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=False)  # never run with debug=True in production
