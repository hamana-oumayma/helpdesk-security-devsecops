"""Rejouer des attaques contrôlées contre NOTRE instance HelpDesk (test uniquement).

Scénarios :
  1. IDOR   : l'attaquant tente de lire le ticket d'une victime  -> HTTP 403 attendu
  2. SQLi   : recherche « ' OR 1=1 -- »                          -> aucune fuite attendue
  3. Force brute légère : 5 mots de passe faux                    -> login_failed

Ensuite /metrics doit montrer les compteurs. Les mots de passe sont générés
à la volée et ne sont jamais affichés.
Usage : python3 scripts/replay_attack.py http://127.0.0.1:18080
"""
import re
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpdesk_client import HelpDeskClient  # noqa: E402


def metric(text, event):
    match = re.search(r'helpdesk_security_events_total\{event="%s"\} (\d+)' % event, text)
    return int(match.group(1)) if match else 0


def main(url):
    suffix = secrets.token_hex(4)
    victim_email, attacker_email = f"victime-{suffix}@lab.invalid", f"attaquant-{suffix}@lab.invalid"
    victim_pw, attacker_pw = secrets.token_urlsafe(18), secrets.token_urlsafe(18)

    before = HelpDeskClient(url).request("GET", "/metrics")[1]

    victim = HelpDeskClient(url)
    victim.register(victim_email, victim_pw)
    victim.login(victim_email, victim_pw)
    victim.form("/tickets/new", {"title": "Ticket confidentiel", "description": "Donnee privee de test"})
    page = victim.request("GET", "/tickets")[1]
    ids = [int(i) for i in re.findall(r'href="/tickets/(\d+)"', page)]
    if not ids:
        raise SystemExit("Ticket de la victime introuvable")
    victim_ticket = max(ids)

    attacker = HelpDeskClient(url)
    attacker.register(attacker_email, attacker_pw)
    attacker.login(attacker_email, attacker_pw)

    status, _, headers = attacker.request("GET", f"/tickets/{victim_ticket}")
    print(f"[IDOR] GET /tickets/{victim_ticket} par l'attaquant -> HTTP {status} "
          f"(request_id={headers.get('X-Request-ID')})")
    if status != 403:
        raise SystemExit("ECHEC: la tentative IDOR n'a pas été refusée")

    status, body, headers = attacker.request("GET", "/search?q=%27+OR+1%3D1+--")
    leaked = "Ticket confidentiel" in body
    print(f"[SQLi] /search ' OR 1=1 -- -> HTTP {status}, fuite={leaked} "
          f"(request_id={headers.get('X-Request-ID')})")
    if leaked:
        raise SystemExit("ECHEC: l'injection SQL a révélé une donnée")

    for _ in range(5):
        HelpDeskClient(url).form("/login", {"email": attacker_email, "password": "mauvais-mot-de-passe"})
    print("[Brute force] 5 connexions échouées envoyées")

    after = HelpDeskClient(url).request("GET", "/metrics")[1]
    ok = True
    for event, minimum in (("forbidden_ticket", 1), ("suspicious_search", 1), ("login_failed", 5)):
        delta = metric(after, event) - metric(before, event)
        print(f"[Métrique] {event}: +{delta}")
        ok &= delta >= minimum
    if not ok:
        raise SystemExit("ECHEC: un compteur de sécurité n'a pas augmenté")
    print("OK: attaques refusées et visibles dans la télémétrie")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
