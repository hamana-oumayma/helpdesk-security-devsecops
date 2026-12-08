"""Analyse les journaux JSON (docker compose logs / kubectl logs) et déclenche le plan de réponse.

Seuls le type d'événement, l'horodatage, le request_id, l'actor_id et la route sont lus :
aucune charge utile ni secret n'est présent dans les journaux.

Usage :
    kubectl -n helpdesk logs deployment/helpdesk | python3 scripts/check_alert.py --report reports/incident.md
Code de sortie 1 si aucun événement de sécurité n'est trouvé (la détection a échoué).
"""
import argparse
import json
import sys
from collections import Counter

PLAYBOOK = {
    "forbidden_ticket": "Accès à un ticket d'autrui (IDOR) — A01 Broken Access Control",
    "suspicious_search": "Motif d'injection SQL dans la recherche — A05 Injection",
    "login_failed": "Échec d'authentification (force brute possible) — A07",
}
# Seuil d'alerte : au-delà, l'incident est qualifié et le plan de réponse est déroulé.
THRESHOLDS = {"forbidden_ticket": 1, "suspicious_search": 1, "login_failed": 5}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", help="écrire la fiche d'incident Markdown ici")
    args = parser.parse_args()

    counts, events = Counter(), []
    for line in sys.stdin:
        try:
            data = json.loads(line.strip())
        except (ValueError, TypeError):
            continue
        if data.get("kind") == "security_event":
            counts[data.get("event")] += 1
            events.append(data)
            print("ALERTE:", data.get("event"), "request_id:", data.get("request_id"),
                  "actor_id:", data.get("actor_id"), "route:", data.get("route"))
    print("Résumé des événements:", dict(counts))
    triggered = [e for e, n in counts.items() if n >= THRESHOLDS.get(e, 1)]

    if args.report:
        lines = ["# Fiche d'incident générée automatiquement", "",
                 "## 1. Détecter", "",
                 "| Horodatage (UTC) | Événement | request_id | actor_id | route |",
                 "|---|---|---|---|---|"]
        lines += [f"| {e.get('timestamp')} | {e.get('event')} | {e.get('request_id')} | "
                  f"{e.get('actor_id')} | {e.get('route')} |" for e in events]
        lines += ["", "## 2. Qualifier", ""]
        for event in triggered:
            lines.append(f"- **{event}** ×{counts[event]} (seuil {THRESHOLDS.get(event, 1)}) : {PLAYBOOK.get(event, '')}")
        actors = sorted({str(e.get('actor_id')) for e in events if e.get('actor_id') is not None})
        lines += ["", f"Comptes impliqués (actor_id) : {', '.join(actors) or 'anonyme'}", "",
                  "## 3. Contenir", "",
                  "- Requêtes refusées par l'application (HTTP 403 / aucune donnée renvoyée).",
                  "- Action manuelle : suspendre le compte concerné, limiter son trafic.", "",
                  "## 4. Éradiquer", "",
                  "- Vérifier le contrôle owner_id/rôle et les requêtes paramétrées ; relancer `pytest`.", "",
                  "## 5. Rétablir", "",
                  "- Reconstruire l'image, relancer le Security Gate, rétablir l'accès normal.", "",
                  "## 6. Apprendre", "",
                  "- Ajouter un test de non-régression et compléter la chronologie (impact, limites).", ""]
        with open(args.report, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
        print("Fiche d'incident écrite :", args.report)

    if not triggered:
        sys.exit(1)
    print("PLAN DE RÉPONSE DÉCLENCHÉ pour :", ", ".join(triggered))


if __name__ == "__main__":
    main()
