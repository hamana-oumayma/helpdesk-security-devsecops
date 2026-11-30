#!/usr/bin/env bash
# Run on a Linux Jenkins agent with Docker CLI and permission to use its Docker engine.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p reports
IMAGE_TAG="${IMAGE_TAG:-helpdesk-security:local}"

say() { printf '\n========== %s ==========\n' "$1"; }

# All five checks are individually failing gates: no '|| true'.
say '1/5 SAST - Semgrep code application seulement (lab exclu par politique documentée)'
docker run --rm --network bridge -v "$PWD:/work:ro" -w /work \
  semgrep/semgrep:latest semgrep scan --config p/python --severity ERROR --error app

say '2/5 SCA - Trivy dependencies (critical CVEs)'
docker run --rm -v "$PWD:/work:ro" -w /work \
  aquasec/trivy:latest fs --scanners vuln --severity CRITICAL --exit-code 1 \
  --no-progress requirements.txt

say '3/5 Image - Trivy vulnerabilities and Docker settings'
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/trivy:latest image --severity CRITICAL --exit-code 1 \
  --no-progress "$IMAGE_TAG"

say '4/5 Secrets - Gitleaks history (redacted output)'
docker run --rm -v "$PWD:/work:ro" -w /work \
  ghcr.io/gitleaks/gitleaks:latest git --source . --redact --exit-code 1

say '5/5 IaC - Trivy configuration (high/critical)'
docker run --rm -v "$PWD:/work:ro" -w /work \
  aquasec/trivy:latest config --severity HIGH,CRITICAL --exit-code 1 \
  --no-progress Dockerfile
docker run --rm -v "$PWD:/work:ro" -w /work \
  aquasec/trivy:latest config --severity HIGH,CRITICAL --exit-code 1 \
  --no-progress k8s/

say 'Security Gate OK'
