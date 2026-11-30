"""Rotate the LOCAL demo application signing secret BEFORE removing leaked history.
This invalidates all current sessions. External provider tokens also need to be revoked
at their issuer (this script cannot revoke third-party tokens).
"""
import os
import secrets
from pathlib import Path

path = Path(__file__).resolve().parents[1] / ".env"
if not path.exists():
    raise SystemExit(".env absent")
lines = path.read_text(encoding="utf-8").splitlines()
replaced = False
for index, line in enumerate(lines):
    if line.startswith("SECRET_KEY="):
        lines[index] = "SECRET_KEY=" + secrets.token_urlsafe(48)
        replaced = True
if not replaced:
    raise SystemExit("SECRET_KEY absent")
path.write_text("\n".join(lines) + "\n", encoding="utf-8")
if os.name != "nt":
    path.chmod(0o600)
print("Clé locale changée. Redémarrer l'application et forcer la déconnexion des sessions.")
