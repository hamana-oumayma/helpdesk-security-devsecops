#!/usr/bin/env bash
# Verify that a non-compliant workload is rejected. Does not create a running pod.
set -euo pipefail
cd "$(dirname "$0")/.."
if kubectl -n helpdesk apply --dry-run=server -f examples/unsafe-pod.yaml > /tmp/helpdesk-admission.out 2>&1; then
  echo 'ECHEC: Pod non conforme accepté (Kyverno/PSA pas actif ou dry-run bypass)' >&2
  cat /tmp/helpdesk-admission.out
  exit 1
else
  cat /tmp/helpdesk-admission.out
  echo 'OK: workload non conforme refusé.'
fi
