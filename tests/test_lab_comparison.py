"""Run insecure baseline ONLY in an isolated Flask test client; no network."""
import importlib.util
import os
from pathlib import Path


def lab_client(tmp_path, monkeypatch):
    monkeypatch.setenv("LAB_ONLY", "1")
    monkeypatch.setenv("LAB_PASSWORD", "LabPasswordThatIsNotReal123")
    source = Path(__file__).resolve().parents[1] / "labs" / "baseline.py"
    spec = importlib.util.spec_from_file_location("lab_baseline", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    lab = module.create_lab_app(tmp_path / "lab.db")
    lab.config["TESTING"] = True
    client = lab.test_client()
    client.post("/login", data={
        "email": "alice@lab.invalid", "password": "LabPasswordThatIsNotReal123"
    })
    return client


def test_baseline_idor_exploitable(tmp_path, monkeypatch):
    c = lab_client(tmp_path, monkeypatch)
    assert b"Bob private lab" in c.get("/tickets/2").data


def test_baseline_sql_injection_exploitable(tmp_path, monkeypatch):
    c = lab_client(tmp_path, monkeypatch)
    result = c.get("/search", query_string={"q": "' OR 1=1 -- "})
    assert b"Bob secret" in result.data


def test_baseline_xss_exploitable(tmp_path, monkeypatch):
    c = lab_client(tmp_path, monkeypatch)
    payload = '<img src=x onerror=alert(1)>'
    result = c.get("/search", query_string={"q": payload})
    assert payload.encode() in result.data


def test_baseline_httponly_missing(tmp_path, monkeypatch):
    c = lab_client(tmp_path, monkeypatch)
    c.get("/")
    response = c.post("/login", data={
        "email":"alice@lab.invalid", "password":"LabPasswordThatIsNotReal123"
    })
    assert "HttpOnly" not in response.headers.get("Set-Cookie", "")
