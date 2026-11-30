#!/usr/bin/env bash
# Authenticated OWASP ZAP scan AFTER successful Kubernetes deployment.
# Linux Jenkins agent: kind, kubectl and local Docker Engine must be available.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ZAP_USER:?Configure Jenkins Username/Password credentials}"
: "${ZAP_PASS:?Configure Jenkins Username/Password credentials}"
mkdir -p reports
kubectl -n helpdesk port-forward --address 127.0.0.1 service/helpdesk 18080:80 >reports/port-forward.log 2>&1 &
PF_PID=$!
trap 'kill "$PF_PID" 2>/dev/null || true' EXIT
for i in $(seq 1 40); do
  if curl -fsS --max-time 2 http://127.0.0.1:18080/health >/dev/null; then break; fi
  sleep 1
done
curl -fsS http://127.0.0.1:18080/health >/dev/null

ZAP_TARGET="http://127.0.0.1:18080"
export ZAP_TARGET ZAP_USER ZAP_PASS
# --network=host is for a LOCAL LINUX agent only. The scanned target is loopback.
sudo chown 1000:1000 "$PWD/reports"
docker run --rm --network host \
  -e ZAP_TARGET -e ZAP_USER -e ZAP_PASS \
  -v "$PWD/zap:/zap/wrk/plan:ro" \
  -v "$PWD/reports:/zap/wrk/reports" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap.sh -cmd -autorun /zap/wrk/plan/automation.yaml
