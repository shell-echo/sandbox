#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${SANDBOX_URL:-http://127.0.0.1:8080}"

echo "1) Health check"
curl -fsS "${BASE_URL}/health"
echo

echo "2) Create sandbox instance"
CREATED=$(curl -fsS -X POST "${BASE_URL}/instances" \
  -H 'Content-Type: application/json' \
  -d '{"name":"quickstart-demo","workload":"shell"}')
echo "${CREATED}"

echo "3) List sandbox instances"
curl -fsS "${BASE_URL}/instances"
echo

echo "4) Prometheus metrics"
curl -fsS "${BASE_URL}/metrics" | head -n 10
