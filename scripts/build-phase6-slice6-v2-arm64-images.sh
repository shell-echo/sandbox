#!/usr/bin/env bash
set -euo pipefail

# Build all 15 Phase 6 Slice 6 V2 production role OCI images (linux/arm64)
# from clean HEAD with exact probed entrypoints and record their image IDs
# and binary SHA-256 digests into ${OUT_DIR}/image-manifest.json.
#
# Usage:
#   scripts/build-phase6-slice6-v2-arm64-images.sh [OUT_DIR]

umask 022

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

ARCH="$(uname -m)"
if [[ "$(uname -s)" != "Linux" || ( "${ARCH}" != "aarch64" && "${ARCH}" != "arm64" ) ]]; then
  echo "ERROR: must run on Linux ARM64 (aarch64), got $(uname -s)/${ARCH}" >&2
  exit 2
fi

OUT_DIR="${1:-${REPO_ROOT}/out/slice6-v2-arm64-images}"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

mkdir -p "${OUT_DIR}"
BIN_DIR="${STAGE_DIR}/bins"
mkdir -p "${BIN_DIR}"

BASE_IMAGE="${SLICE6_V2_ALPINE_BASE:-docker.io/library/alpine@sha256:d858bb5442632a31bd4bca6c5e601dbe6b536fd7942092ea6a08a0a95805693c}"
GIT_REV="$(git rev-parse HEAD)"

echo "==> Pulling pinned Alpine ARM64 base: ${BASE_IMAGE}"
docker image inspect "${BASE_IMAGE}" >/dev/null 2>&1 || docker pull -q "${BASE_IMAGE}"

echo "==> Building static linux/arm64 binaries from HEAD (${GIT_REV:0:12})..."
build_bin() {
  local name="$1"
  local pkg="$2"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid=" \
    -o "${BIN_DIR}/${name}" "${pkg}"
  chmod 0555 "${BIN_DIR}/${name}"
}

build_bin "phase6-fd-loader" "./cmd/phase6-fd-loader"
build_bin "core" "."
for cmd_name in \
  break-glass-controller \
  certificate-controller \
  egress-policy-state-authority \
  workload-credential-controller-v2 \
  workload-material-agent \
  workload-tls-agent \
  provider-docker-control \
  egress-policy-broker \
  phase6-ingress-relay \
  browser-action-ingress \
  browser-executor-backend \
  desktop-executor-backend \
  provider-artifact-scanner; do
  build_bin "${cmd_name}" "./cmd/${cmd_name}"
done

MANIFEST_TMP="${STAGE_DIR}/entries.jsonl"
: > "${MANIFEST_TMP}"

build_fd_image() {
  local target="$1"
  local bin_name="$2"
  local tag="sandbox-runtime/phase6-v2-${target}:${GIT_REV:0:12}"
  local ctx="${STAGE_DIR}/ctx-${target}"
  mkdir -p "${ctx}"
  cp -p "${BIN_DIR}/phase6-fd-loader" "${ctx}/phase6-fd-loader"
  cp -p "${BIN_DIR}/${bin_name}" "${ctx}/phase6-role"
  cat > "${ctx}/Dockerfile" <<EOF
FROM ${BASE_IMAGE}
COPY phase6-fd-loader /usr/local/bin/phase6-fd-loader
COPY phase6-role /usr/local/bin/phase6-role
ENTRYPOINT ["/bin/sh","-ec","exec 3</dev/null 4</dev/null 5</dev/null 6</dev/null; exec /usr/local/bin/phase6-fd-loader"]
EOF
  docker build -q -t "${tag}" "${ctx}" >/dev/null
  local img_id bin_sha oci_tar index_digest manifest_digest cfg_digest
  img_id="$(docker image inspect --format '{{.Id}}' "${tag}")"
  bin_sha="sha256:$(sha256sum "${ctx}/phase6-role" | awk '{print $1}')"
  oci_tar="${OUT_DIR}/${target}.oci.tar"
  docker save -o "${oci_tar}" "${tag}"
  index_digest="sha256:$(tar -xOf "${oci_tar}" index.json 2>/dev/null | sha256sum | awk '{print $1}')"
  manifest_digest="$(tar -xOf "${oci_tar}" index.json 2>/dev/null | jq -r '.manifests[0].digest // empty')"
  if [[ -z "${manifest_digest}" ]]; then
    manifest_digest="sha256:$(sha256sum "${oci_tar}" | awk '{print $1}')"
  fi
  cfg_digest="$(tar -xOf "${oci_tar}" "blobs/sha256/${manifest_digest#sha256:}" 2>/dev/null | jq -r '.config.digest // empty')"
  if [[ -n "${cfg_digest}" ]]; then
    img_id="${cfg_digest}"
  fi
  printf '{"target":"%s","class":"fd_loader","tag":"%s","image_id":"%s","index_digest":"%s","manifest_digest":"%s","binary_sha256":"%s"}\n' \
    "${target}" "${tag}" "${img_id}" "${index_digest}" "${manifest_digest}" "${bin_sha}" >> "${MANIFEST_TMP}"
  echo "  [fd_loader] ${target} -> config=${img_id} manifest=${manifest_digest} index=${index_digest}"
}

build_direct_image() {
  local target="$1"
  local bin_name="$2"
  local from_image="${3:-${BASE_IMAGE}}"
  local tag="sandbox-runtime/phase6-v2-${target}:${GIT_REV:0:12}"
  local ctx="${STAGE_DIR}/ctx-${target}"
  mkdir -p "${ctx}"
  cp -p "${BIN_DIR}/${bin_name}" "${ctx}/phase6-role"
  cat > "${ctx}/Dockerfile" <<EOF
FROM ${from_image}
COPY phase6-role /usr/local/bin/phase6-role
ENTRYPOINT ["/usr/local/bin/phase6-role"]
EOF
  docker build -q -t "${tag}" "${ctx}" >/dev/null
  local img_id bin_sha oci_tar index_digest manifest_digest cfg_digest
  img_id="$(docker image inspect --format '{{.Id}}' "${tag}")"
  bin_sha="sha256:$(sha256sum "${ctx}/phase6-role" | awk '{print $1}')"
  oci_tar="${OUT_DIR}/${target}.oci.tar"
  docker save -o "${oci_tar}" "${tag}"
  index_digest="sha256:$(tar -xOf "${oci_tar}" index.json 2>/dev/null | sha256sum | awk '{print $1}')"
  manifest_digest="$(tar -xOf "${oci_tar}" index.json 2>/dev/null | jq -r '.manifests[0].digest // empty')"
  if [[ -z "${manifest_digest}" ]]; then
    manifest_digest="sha256:$(sha256sum "${oci_tar}" | awk '{print $1}')"
  fi
  cfg_digest="$(tar -xOf "${oci_tar}" "blobs/sha256/${manifest_digest#sha256:}" 2>/dev/null | jq -r '.config.digest // empty')"
  if [[ -n "${cfg_digest}" ]]; then
    img_id="${cfg_digest}"
  fi
  printf '{"target":"%s","class":"direct","tag":"%s","image_id":"%s","index_digest":"%s","manifest_digest":"%s","binary_sha256":"%s"}\n' \
    "${target}" "${tag}" "${img_id}" "${index_digest}" "${manifest_digest}" "${bin_sha}" >> "${MANIFEST_TMP}"
  echo "  [direct]    ${target} -> config=${img_id} manifest=${manifest_digest} index=${index_digest}"
}

echo "==> Building 8 FD-loader ARM64 OCI images..."
build_fd_image "break-glass-controller" "break-glass-controller"
build_fd_image "certificate-controller" "certificate-controller"
build_fd_image "egress-policy-state-authority" "egress-policy-state-authority"
build_fd_image "workload-credential-controller-v2" "workload-credential-controller-v2"
build_fd_image "workload-material-agent" "workload-material-agent"
build_fd_image "workload-tls-agent" "workload-tls-agent"
build_fd_image "provider-docker-control" "provider-docker-control"
build_fd_image "dedicated-tls-agent" "workload-tls-agent"

echo "==> Building 7 direct ARM64 OCI images..."
build_direct_image "core" "core"
build_direct_image "egress-policy-broker" "egress-policy-broker"
build_direct_image "phase6-ingress-relay" "phase6-ingress-relay"
build_direct_image "browser-action-ingress" "browser-action-ingress"
build_direct_image "browser-executor-backend" "browser-executor-backend"
build_direct_image "desktop-executor-backend" "desktop-executor-backend"
build_direct_image "provider-artifact-scanner" "provider-artifact-scanner" "clamav/clamav@sha256:6d0680780fd29855cb7018f68272cb520821f614259e2066f8ec669069ac91b3"

jq -s --arg rev "${GIT_REV}" --arg base "${BASE_IMAGE}" \
  '{revision: $rev, platform: "linux/arm64", base_image: $base, images: .}' \
  "${MANIFEST_TMP}" > "${OUT_DIR}/image-manifest.json"

echo "==> Built 15/15 ARM64 role images: ${OUT_DIR}/image-manifest.json"
