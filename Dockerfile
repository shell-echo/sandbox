# syntax=docker/dockerfile:1

ARG GO_VERSION=1.26
ARG BUILDER_BASE_DIGEST=sha256:51a7c389a5ddaf82f527191a1e9bff9928655130a44e4975dd1d7e0acf59f1ae
ARG RUNTIME_BASE_DIGEST=sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
ARG VCS_REF=unknown
ARG SOURCE_DATE_EPOCH=0

# Pin the multi-platform base indexes. Updating either digest is a reviewed
# supply-chain change and must regenerate the release profile/SBOM.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine@${BUILDER_BASE_DIGEST} AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG SOURCE_DATE_EPOCH=0

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN set -eux; \
    export CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" GOTOOLCHAIN=local GOENV=off GOWORK=off; \
    if [ "${TARGETARCH}" = "arm64" ]; then export GOARM64=v8.0; fi; \
    if [ "${TARGETARCH}" = "amd64" ]; then export GOAMD64=v1; fi; \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /out/sandbox-runtime .; \
    touch -d "@${SOURCE_DATE_EPOCH}" /out/sandbox-runtime

FROM alpine:3@${RUNTIME_BASE_DIGEST}

ARG BUILDER_BASE_DIGEST=sha256:51a7c389a5ddaf82f527191a1e9bff9928655130a44e4975dd1d7e0acf59f1ae
ARG RUNTIME_BASE_DIGEST=sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
ARG VCS_REF=unknown
ARG SOURCE_DATE_EPOCH=0

LABEL org.opencontainers.image.title="sandbox-runtime" \
      org.opencontainers.image.description="sandbox-runtime production application binary (digest-only release)" \
      org.opencontainers.image.source="https://github.com/shell-echo/sandbox-runtime" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="1970-01-01T00:00:00Z" \
      org.opencontainers.image.base.name="docker.io/library/alpine:3" \
      org.opencontainers.image.base.digest="${RUNTIME_BASE_DIGEST}" \
      io.github.shell-echo.sandbox-runtime.provenance.builder-base-digest="${BUILDER_BASE_DIGEST}" \
      io.github.shell-echo.sandbox-runtime.provenance.runtime-base-digest="${RUNTIME_BASE_DIGEST}" \
      io.github.shell-echo.sandbox-runtime.provenance.source-date-epoch="${SOURCE_DATE_EPOCH}"

WORKDIR /app

RUN apk add --no-cache ca-certificates

ARG USERNAME=sandbox
ARG USER_UID=1000
ARG USER_GID=$USER_UID

RUN set -eux; \
    addgroup -g ${USER_GID} ${USERNAME}; \
    adduser -u ${USER_UID} -G ${USERNAME} -D -H -s /sbin/nologin ${USERNAME}; \
    chown ${USERNAME}:${USERNAME} /app

COPY --from=builder /out/sandbox-runtime /usr/local/bin/sandbox-runtime

USER ${USER_UID}:${USER_GID}

ENTRYPOINT ["sandbox-runtime"]
CMD ["serve"]
