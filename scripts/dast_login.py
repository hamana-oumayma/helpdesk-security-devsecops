"""Se connecter à NOTRE instance et afficher le cookie de session pour ZAP.

Le mot de passe est lu dans la variable d'environnement DAST_PASS (jamais en argument).
Usage :
    DAST_PASS=... python3 scripts/dast_login.py http://127.0.0.1:18080 zap@lab.invalid
    DAST_PASS=... python3 scripts/dast_login.py http://127.0.0.1:8089 alice@lab.invalid --no-csrf
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpdesk_client import HelpDeskClient  # noqa: E402


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    url, email = argv[1], argv[2]
    password = os.environ.get("DAST_PASS")
    if not password:
        raise SystemExit("DAST_PASS absent")
    client = HelpDeskClient(url)
    client.login(email, password, with_csrf="--no-csrf" not in argv)
    print(client.session_cookie())


if __name__ == "__main__":
    main(sys.argv)
