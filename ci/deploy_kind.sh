#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${IMAGE_TAG:=helpdesk-security:local}"
: "${KIND_CLUSTER:=helpdesk}"

kubectl apply -f k8s/namespace.yaml
if ! kubectl -n helpdesk get secret helpdesk-runtime >/dev/null 2>&1; then
  echo 'ERREUR: générer le secret local avant le déploiement: python scripts/k8s_secret.py' >&2
  exit 1
fi
kind load docker-image "$IMAGE_TAG" --name "$KIND_CLUSTER"
# Use a single immutable image per build; substitute only controlled image string.
# CI uses IMAGE_TAG=helpdesk-security:local by default.
kubectl apply -f k8s/serviceaccount.yaml -f k8s/pvc.yaml -f k8s/app.yaml -f k8s/networkpolicy.yaml
kubectl -n helpdesk set image deployment/helpdesk web="$IMAGE_TAG"
kubectl -n helpdesk rollout status deployment/helpdesk --timeout=180s
kubectl -n helpdesk get pods -o wide
