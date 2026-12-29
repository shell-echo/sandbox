#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CLEANUP_TMP_DIR=""

cleanup() {
  if [[ -n "${CLEANUP_TMP_DIR}" && -d "${CLEANUP_TMP_DIR}" ]]; then
    rm -rf "${CLEANUP_TMP_DIR}"
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
Usage: ./examples/production-coding/run.sh [--check | --init <dir> [--force] | --live | --help]

Modes:
  --check             (default) Zero-Docker verification: builds sandbox, runs
                      `sandbox init --profile prod-coding` in a temp directory,
                      verifies 0600/0700 permissions, checks all 4 role
                      configs with `sandbox doctor --json`, and verifies
                      `--strict` rejects pre-launch placeholders with valid JSON.
  --init <dir>        Scaffolds a persistent 4-role prod-coding starter bundle
                      into <dir> and runs human-readable `sandbox doctor` on
                      all 4 role configs (does not start services).
                      Optional: pass --force after <dir> to overwrite.
  --live              Requires Docker. Runs the real-binary PostgreSQL 18 +
                      Docker CodingShell vertical integration test
                      (TestProductProductionCodingExecutionEndToEnd), which
                      uses isolated ephemeral test fixtures rather than the
                      unconfigured starter placeholders.
  -h, --help          Show this help message.
EOF
}

check_mode_perm() {
  local path="$1"
  local want="$2"
  local got
  if stat -c '%a' "${path}" >/dev/null 2>&1; then
    got="$(stat -c '%a' "${path}")"
  else
    got="$(stat -f '%Lp' "${path}")"
  fi
  if [[ "${got}" != "${want}" ]]; then
    echo "ERROR: ${path} has mode ${got}, expected ${want}" >&2
    return 1
  fi
}

build_sandbox_bin() {
  local dest="$1"
  (cd "${REPO_ROOT}" && go build -o "${dest}" .)
}

run_check() {
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  CLEANUP_TMP_DIR="${tmp_dir}"

  local bin="${SANDBOX_BIN:-${tmp_dir}/sandbox}"
  local out_dir="${tmp_dir}/prod-coding"

  if [[ -z "${SANDBOX_BIN:-}" ]]; then
    echo "==> Building sandbox binary..."
    build_sandbox_bin "${bin}"
  fi

  echo "==> Scaffolding 4-role prod-coding starter bundle..."
  "${bin}" init --profile prod-coding --out "${out_dir}" >/dev/null

  echo "==> Verifying strict directory and file permissions..."
  check_mode_perm "${out_dir}/secrets" "700"
  check_mode_perm "${out_dir}/secrets/product" "700"
  check_mode_perm "${out_dir}/secrets/product-migration" "700"
  check_mode_perm "${out_dir}/secrets/provider" "700"
  check_mode_perm "${out_dir}/secrets/provider-migration" "700"
  check_mode_perm "${out_dir}/runtime" "700"
  check_mode_perm "${out_dir}/runtime/provider-data" "700"
  check_mode_perm "${out_dir}/runtime/provider-staging" "700"

  for f in product.toml product-migrate.toml provider.toml provider-migrate.toml .env; do
    check_mode_perm "${out_dir}/${f}" "600"
  done

  echo "==> Validating all 4 role configs with sandbox doctor --json and --strict..."
  local roles=(
    "product.toml:product_serve:configuration=ok,material_agent_socket=warn,product_provider_execution=warn,product_api_port=ok|warn:material_agent_socket,product_provider_execution"
    "product-migrate.toml:product_migrate:configuration=ok,material_agent_socket=warn:material_agent_socket"
    "provider.toml:provider_serve:configuration=ok,material_agent_socket=warn,provider_contract_revision=ok,provider_capability_metadata=warn,provider_runtime_user=ok|warn,provider_artifact_scanners=warn,container_runtime=ok|warn,provider_coding_image=warn,provider_transport_port=ok|warn,provider_probe_port=ok|warn:material_agent_socket,provider_capability_metadata,provider_artifact_scanners,provider_coding_image"
    "provider-migrate.toml:provider_migrate:configuration=ok,material_agent_socket=warn:material_agent_socket"
  )

  for entry in "${roles[@]}"; do
    IFS=':' read -r file want_role expect_spec strict_warns <<< "${entry}"
    local cfg="${out_dir}/${file}"
    local report_json="${tmp_dir}/${file}.doctor.json"
    "${bin}" doctor --json --config "${cfg}" > "${report_json}"

    local strict_json="${tmp_dir}/${file}.strict.json"
    local strict_rc=0
    "${bin}" doctor --strict --json --config "${cfg}" >"${strict_json}" 2>/dev/null || strict_rc=$?
    if [[ "${strict_rc}" -eq 0 ]]; then
      echo "ERROR: expected sandbox doctor --strict to exit non-zero on ${file}" >&2
      return 1
    fi

    python3 - "${report_json}" "${strict_json}" "${file}" "${want_role}" "${expect_spec}" "${strict_warns}" <<'PY'
import json
import sys

report_path, strict_path, filename, want_role, expect_csv, strict_warns_csv = sys.argv[1:7]

def parse_checks(path, label):
    with open(path, "r", encoding="utf-8") as fh:
        rep = json.load(fh)
    if rep.get("role") != want_role:
        raise SystemExit(f"{filename} ({label}): expected role={want_role!r}, got {rep.get('role')!r}")
    if rep.get("healthy") is not True:
        raise SystemExit(f"{filename} ({label}): expected healthy=true, got {rep.get('healthy')!r}")
    if rep.get("ready") is not False:
        raise SystemExit(f"{filename} ({label}): expected ready=false, got {rep.get('ready')!r}")

    checks = {}
    for c in rep.get("checks", []):
        name = c.get("name")
        if not name:
            raise SystemExit(f"{filename} ({label}): check missing name: {c}")
        if name in checks:
            raise SystemExit(f"{filename} ({label}): duplicate check name {name!r}")
        status = c.get("status")
        if status not in ("ok", "warn", "fail"):
            raise SystemExit(f"{filename} ({label}): invalid status {status!r} for {name!r}")
        if status == "fail":
            raise SystemExit(f"{filename} ({label}): unexpected fail check {name!r}: {c}")
        checks[name] = status
    return checks

expected = {}
for pair in expect_csv.split(","):
    name, allowed = pair.split("=", 1)
    expected[name] = set(allowed.split("|"))

for path, label in ((report_path, "doctor"), (strict_path, "strict")):
    checks = parse_checks(path, label)
    if set(checks.keys()) != set(expected.keys()):
        raise SystemExit(
            f"{filename} ({label}): check set mismatch: got={sorted(checks)} want={sorted(expected)}"
        )
    for name, allowed_statuses in expected.items():
        if checks[name] not in allowed_statuses:
            raise SystemExit(
                f"{filename} ({label}): check {name!r} status={checks[name]!r}, allowed={sorted(allowed_statuses)}"
            )
    if label == "strict":
        for warn_name in strict_warns_csv.split(","):
            if checks.get(warn_name) != "warn":
                raise SystemExit(
                    f"{filename} (strict): expected pre-launch warn on {warn_name!r}, got {checks.get(warn_name)!r}"
                )

print(f"  [PASS] {filename}: role={want_role} healthy=true ready=false checks={len(expected)} (--strict rejected as expected)")
PY
  done
  echo "ALL prod-coding onboarding checks passed."
}

run_init_dir() {
  local target_dir="$1"
  local force_flag="${2:-}"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  CLEANUP_TMP_DIR="${tmp_dir}"

  local bin="${SANDBOX_BIN:-${tmp_dir}/sandbox}"
  if [[ -z "${SANDBOX_BIN:-}" ]]; then
    echo "==> Building sandbox binary..."
    build_sandbox_bin "${bin}"
  fi

  if [[ -n "${force_flag}" ]]; then
    "${bin}" init --profile prod-coding --out "${target_dir}" --force
  else
    "${bin}" init --profile prod-coding --out "${target_dir}"
  fi

  echo
  echo "==> Running sandbox doctor across all 4 role configs..."
  for file in product-migrate.toml provider-migrate.toml provider.toml product.toml; do
    echo "----------------------------------------------------------------"
    "${bin}" doctor --config "${target_dir}/${file}"
  done
}

run_live() {
  if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "ERROR: --live requires a running Docker daemon." >&2
    exit 1
  fi
  echo "==> Running real-binary PostgreSQL 18 + Docker CodingShell vertical E2E..."
  echo "    (Uses isolated ephemeral test PKI, material agents, DB roles, and CodingShell fixtures.)"
  (
    cd "${REPO_ROOT}"
    SANDBOX_PRODUCT_EXECUTION_INTEGRATION=1 \
      go test -tags=integration -race -v -count=1 ./cmd -run '^TestProductProductionCodingExecutionEndToEnd$'
  )
}

mode="${1:---check}"
case "${mode}" in
  --check)
    if [[ $# -gt 1 ]]; then
      echo "ERROR: unexpected arguments for --check" >&2
      usage >&2
      exit 2
    fi
    run_check
    ;;
  --init)
    if [[ $# -lt 2 || $# -gt 3 ]]; then
      echo "ERROR: --init requires <dir> and optional --force" >&2
      usage >&2
      exit 2
    fi
    if [[ $# -eq 3 && "$3" != "--force" ]]; then
      echo "ERROR: unexpected third argument $3 (expected --force)" >&2
      usage >&2
      exit 2
    fi
    run_init_dir "$2" "${3:-}"
    ;;
  --live)
    if [[ $# -gt 1 ]]; then
      echo "ERROR: unexpected arguments for --live" >&2
      usage >&2
      exit 2
    fi
    run_live
    ;;
  -h|--help)
    usage
    ;;
  *)
    echo "ERROR: unknown option ${mode}" >&2
    usage >&2
    exit 2
    ;;
esac
