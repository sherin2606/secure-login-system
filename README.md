# 🔐 Secure Login System

A web authentication system built with Python and Flask that demonstrates secure coding practices from the OWASP Top 10. It includes user registration, login, a protected dashboard and logout, with security controls built into each step.

## ✨ Security Features

| Control | How it is done | Protects against |
|---------|----------------|------------------|
| Password hashing | bcrypt with a unique salt per password (cost factor 12) | Stolen database, rainbow tables |
| Parameterized queries | All SQL uses `?` placeholders | SQL injection |
| Input validation | Server-side checks on username, email and password | Malformed or malicious input |
| Password policy | 8-64 characters, upper/lower case, digit, special character | Weak passwords |
| CSRF tokens | Flask-WTF on every form, including logout | Cross-site request forgery |
| Secure sessions | HttpOnly and SameSite cookies, 15-minute lifetime, session reset on login | Session theft, session fixation |
| Account lockout | Locked for 15 minutes after 5 failed attempts | Brute-force and password guessing |
| Generic error messages | "Invalid username or password" for every failure; dummy hash check for unknown users | Username enumeration, timing differences |
| Security headers | CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Cache-Control | Clickjacking, MIME sniffing, caching of private pages |
| Safe defaults | Debug mode off, secret key from environment | Information leakage |

## 🛠️ Tech Stack

Python, Flask, Flask-WTF, bcrypt, SQLite, pytest, HTML/CSS

## 📁 Project Structure

```
secure-login-system/
├── app.py              # application and security logic
├── test_app.py         # automated security tests
├── requirements.txt
├── templates/          # login, register, dashboard pages
└── static/style.css
```

## ▶️ How to Run

```bash
git clone https://github.com/sherin2606/secure-login-system.git
cd secure-login-system
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser.

Optional settings (environment variables):

```bash
export SECRET_KEY="a-long-random-string"   # keeps sessions valid across restarts
export COOKIE_SECURE=1                      # use when serving over HTTPS
```

## ✅ Running the Tests

```bash
python -m pytest -v
```

The test suite checks that:
- registration and login work
- passwords are stored as bcrypt hashes, never as plain text
- weak passwords and duplicate usernames are rejected
- wrong-username and wrong-password errors look identical
- the account locks after 5 failed attempts, even for the correct password
- a SQL injection attempt does not log the attacker in
- forms without a CSRF token are rejected
- the dashboard requires login and logout clears the session
- security headers are present

## ⚠️ Known Limitations and Future Improvements

- Lockout is per account, not per IP address. Adding IP-based rate limiting (Flask-Limiter) would help against attacks that spread across many accounts.
- The "account locked" message confirms that an account exists. Some systems accept this trade-off for usability.
- Add email verification and password reset with expiring tokens.
- Add two-factor authentication (TOTP).
- Check new passwords against a list of known breached passwords.
- Serve over HTTPS in production (for example behind Nginx) and set `COOKIE_SECURE=1`.

## 👤 Author

**Sherin Bijoy**, BCA (Cybersecurity, Ethical Hacking and Data Analytics)
[GitHub](https://github.com/sherin2606) · [LinkedIn](https://www.linkedin.com/in/sherin-bijoy-3a00582a6)
