"""Create Kubernetes secret from LOCAL .env via stdin (never in Git or CLI args)."""
import json
import os
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
source = root / ".env"
if not source.exists():
    raise SystemExit("Executer d'abord python scripts/init_env.py")
vals = dict(
    line.split("=", 1) for line in source.read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.lstrip().startswith("#") and "=" in line
)
if not vals.get("SECRET_KEY") or vals["SECRET_KEY"].startswith("GENERATE_"):
    raise SystemExit("SECRET_KEY invalide")
payload = {
    "apiVersion": "v1", "kind": "Secret",
    "metadata": {"name": "helpdesk-runtime", "namespace": "helpdesk"},
    "type": "Opaque", "stringData": {"SECRET_KEY": vals["SECRET_KEY"]},
}
subprocess.run(["kubectl", "apply", "-f", "-"],
               input=json.dumps(payload), encoding="utf-8", check=True)
print("Kubernetes secret created or updated (value hidden).")
