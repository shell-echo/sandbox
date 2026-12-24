# syntax=docker/dockerfile:1.7

FROM golang:1.26-bookworm AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" \
    -o /out/sandbox-pod-runtime ./cmd/sandbox-pod-runtime

FROM debian:bookworm-slim AS runtime
ARG INSTALL_BROWSER=false
RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
    && if [ "${INSTALL_BROWSER}" = "true" ]; then \
         apt-get install -y --no-install-recommends chromium fonts-liberation; \
       fi \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 sandbox \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash sandbox \
    && mkdir -p /workspace /uploads /extensions /run/sandbox /var/lib/sandbox-supervisor \
    && chown -R 1000:1000 /workspace /uploads /extensions /run/sandbox /var/lib/sandbox-supervisor

COPY --from=builder /out/sandbox-pod-runtime /usr/local/bin/sandbox-pod-runtime
USER 1000:1000
WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/sandbox-pod-runtime"]
