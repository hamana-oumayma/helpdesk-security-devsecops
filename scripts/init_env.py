"""Generate a LOCAL development SECRET_KEY without displaying or committing it."""
import os
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
path = root / ".env"
if path.exists():
    raise SystemExit(".env existe déjà : aucune modification effectuée.")
path.write_text(f"SECRET_KEY={secrets.token_urlsafe(48)}\nCOOKIE_SECURE=false\n", encoding="utf-8")
if os.name != "nt":
    path.chmod(0o600)
print("Fichier .env local généré (ne jamais committer).")
