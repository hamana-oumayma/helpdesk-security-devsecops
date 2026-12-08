"""Compare deux rapports ZAP (traditional-json) : baseline vulnérable vs version corrigée.

Une faille est « confirmée dynamiquement puis corrigée » si une règle ZAP liée à cette
faille alerte sur la baseline et n'alerte plus sur la version corrigée.
Le script échoue (code 1) si moins de deux failles distinctes sont confirmées, ou si
la version corrigée garde une alerte High.

Usage :
    python3 scripts/compare_zap.py reports/zap-avant.json reports/zap-apres.json \
        --markdown reports/dast-comparatif.md
"""
import argparse
import json
import sys

# Règles ZAP (pluginId) -> faille initiale du projet.
FLAW_RULES = {
    "LAB-02 XSS (réfléchie / stockée)": {"40012", "40014", "40016", "40017", "40026"},
    "LAB-03 Injection SQL": {"40018", "40019", "40020", "40021", "40022", "40024", "40027", "90018"},
    "LAB-04 Cookie de session sans HttpOnly": {"10010"},
}
RISK = {"0": "Info", "1": "Low", "2": "Medium", "3": "High"}


def load_alerts(path):
    with open(path, encoding="utf-8") as handle:
        report = json.load(handle)
    alerts = {}
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            pid = str(alert.get("pluginid"))
            entry = alerts.setdefault(pid, {
                "name": alert.get("alert") or alert.get("name"),
                "risk": RISK.get(str(alert.get("riskcode")), "?"),
                "uris": set(),
            })
            for inst in alert.get("instances", []):
                entry["uris"].add(f"{inst.get('method', 'GET')} {inst.get('uri')} [{inst.get('param', '')}]")
    return alerts


def compare(before, after):
    rows, confirmed = [], []
    for flaw, rules in FLAW_RULES.items():
        hit_before = sorted(r for r in rules if r in before)
        hit_after = sorted(r for r in rules if r in after)
        ok = bool(hit_before) and not hit_after
        if ok:
            confirmed.append(flaw)
        rows.append((flaw,
                     ", ".join(f"{r} {before[r]['name']}" for r in hit_before) or "—",
                     ", ".join(f"{r} {after[r]['name']}" for r in hit_after) or "—",
                     "Confirmée puis corrigée" if ok else ("Non détectée par ZAP" if not hit_before else "Encore présente")))
    high_after = sorted(f"{r} {a['name']}" for r, a in after.items() if a["risk"] == "High")
    return rows, confirmed, high_after


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--markdown")
    parser.add_argument("--min-confirmed", type=int, default=2)
    args = parser.parse_args()

    before, after = load_alerts(args.before), load_alerts(args.after)
    rows, confirmed, high_after = compare(before, after)

    out = ["# DAST comparatif — baseline (avant) vs version corrigée (après)", "",
           "| Faille | Règles ZAP AVANT | Règles ZAP APRÈS | Verdict |", "|---|---|---|---|"]
    out += [f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rows]
    out += ["", f"Failles confirmées dynamiquement puis corrigées : **{len(confirmed)}**", "",
            "## Détail des instances AVANT", ""]
    for flaw, rules in FLAW_RULES.items():
        for rule in sorted(rules & before.keys()):
            for uri in sorted(before[rule]["uris"])[:5]:
                out.append(f"- {flaw} — règle {rule} : `{uri}`")
    out += ["", "## Toutes les alertes (règle : avant → après)", "",
            "| Règle | Nom | Risque | Avant | Après |", "|---|---|---|---|---|"]
    for rule in sorted(before.keys() | after.keys(), key=int):
        info = before.get(rule) or after.get(rule)
        out.append(f"| {rule} | {info['name']} | {info['risk']} | "
                   f"{'oui' if rule in before else 'non'} | {'oui' if rule in after else 'non'} |")
    if high_after:
        out += ["", "**Alertes High restantes après correction :** " + "; ".join(high_after)]
    text = "\n".join(out) + "\n"
    print(text)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as handle:
            handle.write(text)

    if len(confirmed) < args.min_confirmed or high_after:
        print(f"ECHEC: {len(confirmed)} faille(s) confirmée(s) (minimum {args.min_confirmed}), "
              f"{len(high_after)} alerte(s) High restante(s)", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
