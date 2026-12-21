# Minimal unprivileged Scoped API Relay image (ADR 0056 P3).
# Runs as non-root UID 65532 on read-only rootfs with --cap-drop ALL, carrying
# public CA certificates for fixed-origin HTTPS upstream verification.
ARG GO_IMAGE=docker.io/library/golang:1.26.8-alpine3.23

FROM ${GO_IMAGE} AS build

RUN apk add --no-cache ca-certificates

WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/sandbox-egress-relay ./cmd/sandbox-egress-relay
COPY internal/netpolicy ./internal/netpolicy
COPY internal/egresscore ./internal/egresscore
COPY internal/egressrelay ./internal/egressrelay
COPY internal/telemetry ./internal/telemetry

RUN CGO_ENABLED=0 GOOS=linux go build \
	-buildvcs=false \
	-trimpath \
	-ldflags='-s -w -buildid=' \
	-o /out/sandbox-egress-relay \
	./cmd/sandbox-egress-relay

FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/sandbox-egress-relay /sandbox-egress-relay

LABEL org.opencontainers.image.title="sandbox scoped api relay" \
      org.opencontainers.image.description="Unprivileged secret-free fixed-origin HTTPS API relay sidecar" \
      org.opencontainers.image.source="https://github.com/shell-echo/sandbox" \
      org.opencontainers.image.version="sandbox-egress-relay-v1" \
      io.github.shell-echo.sandbox.component="sandbox-egress-relay-v1"

USER 65532:65532
WORKDIR /

HEALTHCHECK --interval=200ms --timeout=1s --start-period=0s --retries=15 \
	CMD ["/sandbox-egress-relay", "healthcheck"]

ENTRYPOINT ["/sandbox-egress-relay"]
CMD ["serve"]
