"""Vérifie la logique de comparaison des rapports ZAP (sans lancer ZAP)."""
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "compare_zap.py"


def report(path, alerts):
    path.write_text(json.dumps({"site": [{"@name": "http://127.0.0.1", "alerts": [
        {"pluginid": pid, "alert": name, "riskcode": risk,
         "instances": [{"uri": "http://127.0.0.1/search", "method": "GET", "param": "q"}]}
        for pid, name, risk in alerts
    ]}]}), encoding="utf-8")
    return str(path)


def run(before, after, tmp_path):
    md = tmp_path / "out.md"
    result = subprocess.run([sys.executable, str(SCRIPT), before, after, "--markdown", str(md)],
                            capture_output=True, text=True)
    return result.returncode, md.read_text(encoding="utf-8")


def test_two_flaws_confirmed_then_fixed(tmp_path):
    before = report(tmp_path / "a.json", [("40012", "Cross Site Scripting (Reflected)", "3"),
                                          ("40018", "SQL Injection", "3"),
                                          ("10010", "Cookie No HttpOnly Flag", "1")])
    after = report(tmp_path / "b.json", [("10049", "Non Storable Content", "0")])
    code, md = run(before, after, tmp_path)
    assert code == 0
    assert "Failles confirmées dynamiquement puis corrigées : **3**" in md


def test_fails_when_flaw_still_present(tmp_path):
    before = report(tmp_path / "a.json", [("40012", "Cross Site Scripting (Reflected)", "3"),
                                          ("40018", "SQL Injection", "3")])
    after = report(tmp_path / "b.json", [("40018", "SQL Injection", "3")])
    code, md = run(before, after, tmp_path)
    assert code == 1
    assert "Encore présente" in md
