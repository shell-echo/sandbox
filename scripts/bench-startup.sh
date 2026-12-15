#!/usr/bin/env bash
set -euo pipefail

# Lightweight container cold-start benchmark for sandbox-runtime images.
# Measures Docker container create+start+ready latency and RSS memory footprint.

IMAGE="${SANDBOX_RUNTIME_BENCH_IMAGE:-alpine:3.23}"
RUNS="${SANDBOX_RUNTIME_BENCH_RUNS:-5}"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker CLI is required" >&2
  exit 1
fi

echo "Benchmarking cold container start (image=${IMAGE}, runs=${RUNS})..."
times=()
for i in $(seq 1 "$RUNS"); do
  name="sandbox-runtime-bench-$$-$i"
  start_ms=$(python3 -c 'import time; print(int(time.time()*1000))')
  docker run -d --rm --name "$name" \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --pids-limit 64 \
    --memory 128m \
    "$IMAGE" sh -c 'sleep 30' >/dev/null
  end_ms=$(python3 -c 'import time; print(int(time.time()*1000))')
  elapsed=$((end_ms - start_ms))
  mem=$(docker stats --no-stream --format '{{.MemUsage}}' "$name" 2>/dev/null || echo "n/a")
  docker rm -f "$name" >/dev/null 2>&1 || true
  times+=("$elapsed")
  echo "  run $i: ${elapsed} ms (mem=${mem})"
done

python3 - "${times[@]}" <<'PY'
import sys
vals = sorted(int(x) for x in sys.argv[1:])
if vals:
    p50 = vals[len(vals)//2]
    p95 = vals[max(0, int(len(vals)*0.95)-1)]
    print(f"Summary: min={vals[0]}ms p50={p50}ms p95={p95}ms max={vals[-1]}ms")
PY
