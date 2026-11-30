#!/usr/bin/env bash
# Only for a NEW kind cluster; never destroys existing clusters.
set -euo pipefail
cd "$(dirname "$0")/.."
kind create cluster --name helpdesk --config k8s/kind-config.yaml
# Official Tigera Calico 3.33 manifest: verify URL and contents before execution.
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.33.0/manifests/calico.yaml
kubectl wait --for=condition=Ready nodes --all --timeout=300s
kubectl apply -f k8s/namespace.yaml
if ! kubectl get deployments -n kyverno kyverno-admission-controller >/dev/null 2>&1; then
  echo 'ATTENTION: installer Kyverno via sa documentation officielle avant deploy_kind.sh.' >&2
fi
