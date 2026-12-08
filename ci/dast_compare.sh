#!/usr/bin/env bash
# DAST COMPARATIF (§4.6) : même scan ZAP authentifié
#   AVANT -> baseline volontairement vulnérable (labs/baseline.py), 127.0.0.1:8089 du runner ;
#   APRÈS -> application corrigée DÉPLOYÉE dans Kubernetes (port-forward 127.0.0.1:18081).
# Les deux cibles sont NOTRE application, en boucle locale sur un runner éphémère.
# La baseline n'est jamais déployée dans Kubernetes ni exposée sur le réseau.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p reports
sudo chown 1000:1000 "$PWD/reports" 2>/dev/null || chmod 777 "$PWD/reports"

pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

wait_http() {
  for _ in $(seq 1 40); do
    if curl -fsS --max-time 2 "$1" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  echo "Cible injoignable : $1" >&2
  return 1
}

# ---------- APRÈS : application corrigée dans Kubernetes ----------
kubectl -n helpdesk port-forward --address 127.0.0.1 svc/helpdesk 18081:80 >reports/pf-compare.log 2>&1 &
pids+=($!)
wait_http http://127.0.0.1:18081/health

AFTER_USER="zapcmp-$(openssl rand -hex 3)@lab.invalid"
AFTER_PASS="$(openssl rand -hex 18)"
printf '%s\n%s\n' "$AFTER_PASS" "$AFTER_PASS" |
  kubectl -n helpdesk exec -i deployment/helpdesk -- flask --app wsgi:app create-user "$AFTER_USER" --role user
AFTER_COOKIE="$(DAST_PASS="$AFTER_PASS" python3 scripts/dast_login.py http://127.0.0.1:18081 "$AFTER_USER")"
echo "::add-mask::$AFTER_COOKIE"

# ---------- AVANT : baseline vulnérable, boucle locale uniquement ----------
python3 -m venv /tmp/labvenv
/tmp/labvenv/bin/pip install -q -r requirements.txt
LAB_PASSWORD="$(openssl rand -hex 18)"
echo "::add-mask::$LAB_PASSWORD"
rm -f labs/lab.sqlite3
LAB_ONLY=1 LAB_PASSWORD="$LAB_PASSWORD" /tmp/labvenv/bin/python labs/baseline.py >reports/baseline.log 2>&1 &
pids+=($!)
wait_http http://127.0.0.1:8089/
BEFORE_COOKIE="$(DAST_PASS="$LAB_PASSWORD" python3 scripts/dast_login.py http://127.0.0.1:8089 alice@lab.invalid --no-csrf)"
echo "::add-mask::$BEFORE_COOKIE"

run_zap() { # $1 cible  $2 cookie  $3 email  $4 mot de passe  $5 rapport
  docker run --rm --network host \
    -e ZAP_TARGET="$1" -e ZAP_COOKIE="$2" -e ZAP_LOGIN_EMAIL="$3" -e ZAP_LOGIN_PASS="$4" -e ZAP_REPORT="$5" \
    -v "$PWD/zap:/zap/wrk/plan:ro" -v "$PWD/reports:/zap/wrk/reports" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap.sh -cmd -autorun /zap/wrk/plan/automation-compare.yaml
}

echo '========== ZAP AVANT (baseline vulnérable) =========='
run_zap http://127.0.0.1:8089 "$BEFORE_COOKIE" alice@lab.invalid "$LAB_PASSWORD" zap-avant.json
echo '========== ZAP APRÈS (Kubernetes, version corrigée) =========='
run_zap http://127.0.0.1:18081 "$AFTER_COOKIE" "$AFTER_USER" "$AFTER_PASS" zap-apres.json

python3 scripts/compare_zap.py reports/zap-avant.json reports/zap-apres.json \
  --markdown reports/dast-comparatif.md
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then cat reports/dast-comparatif.md >> "$GITHUB_STEP_SUMMARY"; fi
