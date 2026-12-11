#!/usr/bin/env bash
set -euo pipefail

# Fail-closed runner for the Phase 6 Slice 6 V2 82-principal formal single-run
# gate on a 32 GiB Linux ARM64 host.
#
# Required env vars:
#   SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH   Absolute path to frozen ProfileV2 JSON
#   SANDBOX_RUNTIME_PHASE6_SLICE6_EVIDENCE_ROOT     Absolute path to run work/evidence root
#   SANDBOX_RUNTIME_PHASE6_SLICE6_SEAL_BUNDLE_DIR   Absolute path to sealed bundle output dir
# Optional env vars:
#   SLICE6_V2_OCI_TARBALL_DIR                       Directory of *.tar OCI archives to `docker load`
#   SLICE6_V2_SKIP_EXTERNAL_PULL=1                  Skip `docker pull` for the 4 pinned external images

umask 022

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

ARCH="$(uname -m)"
if [[ "${ARCH}" != "aarch64" && "${ARCH}" != "arm64" ]]; then
  echo "ERROR: Slice 6 V2 formal gate requires linux/arm64 (aarch64), got: ${ARCH}" >&2
  exit 2
fi
if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: Slice 6 V2 formal gate requires Linux, got: $(uname -s)" >&2
  exit 2
fi

MEM_KB="$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
if (( MEM_KB < 28000000 )); then
  echo "ERROR: Slice 6 V2 formal gate requires >= 28 GiB RAM (32 GiB class), got $((MEM_KB / 1024)) MiB" >&2
  exit 2
fi

: "${SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH:?must set SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH}"
: "${SANDBOX_RUNTIME_PHASE6_SLICE6_EVIDENCE_ROOT:?must set SANDBOX_RUNTIME_PHASE6_SLICE6_EVIDENCE_ROOT}"
: "${SANDBOX_RUNTIME_PHASE6_SLICE6_SEAL_BUNDLE_DIR:?must set SANDBOX_RUNTIME_PHASE6_SLICE6_SEAL_BUNDLE_DIR}"

if [[ ! -f "${SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH}" ]]; then
  echo "ERROR: ProfileV2 file not found: ${SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH}" >&2
  exit 2
fi

mkdir -p "${SANDBOX_RUNTIME_PHASE6_SLICE6_EVIDENCE_ROOT}" "${SANDBOX_RUNTIME_PHASE6_SLICE6_SEAL_BUNDLE_DIR}"
chmod 755 "${SANDBOX_RUNTIME_PHASE6_SLICE6_EVIDENCE_ROOT}" "${SANDBOX_RUNTIME_PHASE6_SLICE6_SEAL_BUNDLE_DIR}"

docker info >/dev/null
go version

if [[ "${SLICE6_V2_SKIP_EXTERNAL_PULL:-0}" != "1" ]]; then
  echo "==> Ensuring 4 pinned external ARM64 images are present..."
  for img in \
    "hashicorp/vault@sha256:47f14a6acb98f48d798a07df7c83f23a6e636e1cf724c5f8ff165cb32667a1e2" \
    "postgres@sha256:866efe7070b471f3a5397edac0e5edd65c23ff056587c6e47c07d008caaedd28" \
    "ghcr.io/valkey-io/valkey@sha256:ccfa19b0d743e48927e1c8c14e39e0acb97b5cea347fef0bfe340247fea920cd" \
    "coredns/coredns@sha256:7efd3c635b03efd68c4e8398fc45f0d993d0e9ab016f72c1cefb0fd6d01aa286"; do
    docker image inspect "${img}" >/dev/null 2>&1 || docker pull "${img}"
  done
fi

if [[ "${SLICE6_V2_BUILD_IMAGES:-0}" == "1" ]]; then
  echo "==> Building 15 HEAD ARM64 role images via build-phase6-slice6-v2-arm64-images.sh..."
  "${REPO_ROOT}/scripts/build-phase6-slice6-v2-arm64-images.sh" "${SANDBOX_RUNTIME_PHASE6_SLICE6_EVIDENCE_ROOT}/arm64-images"
  REFROZEN_PROFILE="${SANDBOX_RUNTIME_PHASE6_SLICE6_EVIDENCE_ROOT}/refrozen-profile-v2.json"
  echo "==> Re-freezing ProfileV2 against HEAD ARM64 image-manifest.json..."
  go run ./cmd/refreeze-phase6-slice6-profile-v2 \
    -base-profile "${SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH}" \
    -image-manifest "${SANDBOX_RUNTIME_PHASE6_SLICE6_EVIDENCE_ROOT}/arm64-images/image-manifest.json" \
    -output "${REFROZEN_PROFILE}" \
    ${SLICE6_V2_DESKTOP_DIGEST:+-desktop-digest "${SLICE6_V2_DESKTOP_DIGEST}"} \
    ${SLICE6_V2_DESKTOP_CONFIG_DIGEST:+-desktop-config-digest "${SLICE6_V2_DESKTOP_CONFIG_DIGEST}"} \
    ${SLICE6_V2_BROWSER_DIGEST:+-browser-digest "${SLICE6_V2_BROWSER_DIGEST}"} \
    ${SLICE6_V2_BROWSER_CONFIG_DIGEST:+-browser-config-digest "${SLICE6_V2_BROWSER_CONFIG_DIGEST}"} \
    ${SLICE6_V2_BROWSER_REFERENCE:+-browser-reference "${SLICE6_V2_BROWSER_REFERENCE}"}
  export SANDBOX_RUNTIME_PHASE6_SLICE6_PROFILE_V2_PATH="${REFROZEN_PROFILE}"
fi

if [[ -n "${SLICE6_V2_OCI_TARBALL_DIR:-}" && -d "${SLICE6_V2_OCI_TARBALL_DIR}" ]]; then
  echo "==> Loading local OCI tarballs from ${SLICE6_V2_OCI_TARBALL_DIR}..."
  shopt -s nullglob
  for tarfile in "${SLICE6_V2_OCI_TARBALL_DIR}"/*.tar; do
    echo "    docker load -i ${tarfile}"
    docker load -i "${tarfile}"
  done
  shopt -u nullglob
fi

echo "==> Running TestSlice6V2Formal82PrincipalSingleRunGate..."
SANDBOX_RUNTIME_PHASE6_SLICE6_FORMAL_V2=1 \
  go test -v -count=1 -timeout 25m -tags phase6slice6gate \
  -run '^TestSlice6V2Formal82PrincipalSingleRunGate$' \
  ./productphase6gate/...

LATEST_BUNDLE="$(ls -1dt "${SANDBOX_RUNTIME_PHASE6_SLICE6_SEAL_BUNDLE_DIR}"/bundle-* 2>/dev/null | head -n 1 || true)"
if [[ -z "${LATEST_BUNDLE}" || ! -d "${LATEST_BUNDLE}" ]]; then
  echo "ERROR: No sealed bundle-* directory produced under ${SANDBOX_RUNTIME_PHASE6_SLICE6_SEAL_BUNDLE_DIR}" >&2
  exit 1
fi

echo "==> Running independent verifier: cmd/verify-product-phase6-slice6-evidence -v2..."
go run ./cmd/verify-product-phase6-slice6-evidence -v2 -evidence-dir "${LATEST_BUNDLE}"
echo "==> Slice 6 V2 formal single-run gate ACCEPTED: ${LATEST_BUNDLE}"
