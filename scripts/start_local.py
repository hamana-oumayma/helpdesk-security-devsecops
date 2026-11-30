"""Local dev startup without python-dotenv dependency; loopback only."""
import os
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
for line in (root / ".env").read_text(encoding="utf-8").splitlines():
    if line and not line.lstrip().startswith("#") and "=" in line:
        key, val = line.split("=", 1)
        os.environ.setdefault(key, val)
os.environ.setdefault("DATABASE_PATH", str(root / "instance" / "helpdesk.sqlite3"))
from app import create_app

app = create_app()
app.run(host="127.0.0.1", port=8080, debug=False)
