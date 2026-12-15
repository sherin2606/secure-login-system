import os
import re
import tempfile

# Use a temporary database for tests (must be set before importing the app)
_tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp.close()
os.environ["DB_PATH"] = _tmp.name

import pytest
import app as appmodule

appmodule.BCRYPT_ROUNDS = 4  # faster hashing during tests only

GOOD_PW = "Str0ng!Passw0rd"


@pytest.fixture()
def client():
    appmodule.app.config["TESTING"] = False  # keep CSRF protection ON
    return appmodule.app.test_client()


def token(client, url):
    html = client.get(url).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def register(client, username, email, pw=GOOD_PW, confirm=None):
    return client.post("/register", data={
        "csrf_token": token(client, "/register"), "username": username,
        "email": email, "password": pw, "confirm": confirm or pw})


def login(client, username, pw):
    return client.post("/login", data={
        "csrf_token": token(client, "/login"), "username": username, "password": pw})


def test_register_and_login(client):
    assert register(client, "alice", "alice@example.com").status_code == 302
    r = login(client, "alice", GOOD_PW)
    assert r.status_code == 302 and r.location.endswith("/dashboard")
    assert b"Welcome, alice" in client.get("/dashboard").data


def test_password_is_hashed_not_plain(client):
    register(client, "bob", "bob@example.com")
    import sqlite3
    row = sqlite3.connect(os.environ["DB_PATH"]).execute(
        "SELECT password_hash FROM users WHERE username='bob'").fetchone()
    assert GOOD_PW.encode() not in row[0] and row[0].startswith(b"$2")


def test_weak_password_rejected(client):
    assert register(client, "carl", "carl@example.com", pw="password").status_code == 400


def test_duplicate_username_rejected(client):
    register(client, "dave", "dave@example.com")
    assert register(client, "dave", "dave2@example.com").status_code == 409


def test_wrong_password_generic_message(client):
    register(client, "erin", "erin@example.com")
    r1 = login(client, "erin", "WrongPass1!")
    r2 = login(client, "nobody", "WrongPass1!")
    assert r1.status_code == r2.status_code == 401
    assert b"Invalid username or password." in r1.data and b"Invalid username or password." in r2.data


def test_account_lockout_after_5_failures(client):
    register(client, "frank", "frank@example.com")
    for _ in range(5):
        assert login(client, "frank", "WrongPass1!").status_code == 401
    assert login(client, "frank", GOOD_PW).status_code == 429  # locked, even with correct password


def test_sql_injection_does_not_log_in(client):
    register(client, "gina", "gina@example.com")
    r = login(client, "gina' OR '1'='1' --", "anything")
    assert r.status_code == 401


def test_csrf_blocks_post_without_token(client):
    r = client.post("/login", data={"username": "x", "password": "y"})
    assert r.status_code == 400


def test_dashboard_requires_login(client):
    r = client.get("/dashboard")
    assert r.status_code == 302 and "/login" in r.location


def test_logout_clears_session(client):
    register(client, "hank", "hank@example.com")
    login(client, "hank", GOOD_PW)
    client.post("/logout", data={"csrf_token": token(client, "/dashboard")})
    assert client.get("/dashboard").status_code == 302


def test_security_headers_present(client):
    h = client.get("/login").headers
    assert h["X-Frame-Options"] == "DENY" and "Content-Security-Policy" in h
