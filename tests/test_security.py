import re


def csrf(client, path="/login"):
    page = client.get(path)
    match = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
    assert match, page.data.decode()
    return match.group(1).decode()


def login(client, username):
    return client.post("/login", data={
        "email": username, "password": "NotARealPassword123!",
        "csrf_token": csrf(client),
    }, follow_redirects=True)


def test_health(client):
    assert client.get("/health").json == {"status": "ok"}


def test_registration_only_user(client, app):
    res = client.post("/register", data={
        "email": "charlie@example.invalid", "password": "Averylongfakesecret!",
        "role": "admin", "csrf_token": csrf(client, "/register"),
    })
    assert res.status_code == 302
    with app.app_context():
        from app.db import get_db
        assert get_db().execute("SELECT role FROM users WHERE email=?", ("charlie@example.invalid",)).fetchone()[0] == "user"


def test_csrf_required(client):
    assert client.post("/login", data={"email":"x", "password":"y"}).status_code == 400


def test_wrong_credentials_and_metric(client):
    assert client.post("/login", data={
        "email": "alice@example.invalid", "password": "nope",
        "csrf_token": csrf(client),
    }).status_code == 200
    assert 'event="login_failed"} 1' in client.get("/metrics").text


def test_idor_block_and_metric(client):
    login(client, "alice@example.invalid")
    assert client.get("/tickets/1").status_code == 200
    assert client.get("/tickets/2").status_code == 403
    assert 'event="forbidden_ticket"} 1' in client.get("/metrics").text


def test_sqli_is_not_exploitable(client):
    login(client, "alice@example.invalid")
    res = client.get("/search", query_string={"q": "' OR 1=1 --"})
    assert res.status_code == 200
    assert b"Bob ticket" not in res.data
    assert 'event="suspicious_search"} 1' in client.get("/metrics").text


def test_xss_escaped(client):
    login(client, "alice@example.invalid")
    xss = '<img src=x onerror=alert(1)>'
    token = csrf(client, "/tickets/new")
    res = client.post("/tickets/new", data={
        "title": "XSS test", "description": xss,
        "csrf_token": token,
    }, follow_redirects=True)
    assert res.status_code == 200
    # HTML structure must be escaped in detail (not served as an HTML img tag)
    detail = client.get("/tickets/3")
    assert b"&lt;img" in detail.data
    assert b"<img src=x" not in detail.data


def test_role_enforcement(client):
    login(client, "alice@example.invalid")
    assert client.post("/tickets/1/status", data={
        "status":"closed", "csrf_token": csrf(client, "/tickets")
    }).status_code == 403
    client.post("/logout", data={"csrf_token": csrf(client, "/tickets")})
    login(client, "admin@example.invalid")
    assert client.post("/tickets/2/status", data={
        "status":"closed", "csrf_token": csrf(client, "/tickets")
    }).status_code == 302
    assert b"closed" in client.get("/tickets/2").data


def test_session_cookie_http_only(client):
    client.get("/")
    response = client.get("/login")
    header = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in header and "SameSite=Lax" in header
