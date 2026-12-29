# Minimal unprivileged transparent egress gateway image (ADR 0056).
# Runs as non-root UID 65532 on read-only rootfs with --cap-drop ALL and
# net.ipv4.ip_unprivileged_port_start=0; fast readiness probe (start-period=0s).
ARG GO_IMAGE=docker.io/library/golang:1.26.8-alpine3.23

FROM ${GO_IMAGE} AS build

WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/sandbox-egress-gateway ./cmd/sandbox-egress-gateway
COPY internal/netpolicy ./internal/netpolicy
COPY internal/egresscore ./internal/egresscore
COPY internal/egressproxy ./internal/egressproxy
COPY internal/egressgateway ./internal/egressgateway
COPY internal/telemetry ./internal/telemetry

RUN apk add --no-cache ca-certificates && \
	CGO_ENABLED=0 GOOS=linux go build \
	-buildvcs=false \
	-trimpath \
	-ldflags='-s -w -buildid=' \
	-o /out/sandbox-egress-gateway \
	./cmd/sandbox-egress-gateway

FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/sandbox-egress-gateway /sandbox-egress-gateway

LABEL org.opencontainers.image.title="sandbox unified egress gateway" \
      org.opencontainers.image.description="Per-slot unprivileged transparent DNS/HTTP/TLS egress enforcement gateway" \
      org.opencontainers.image.source="https://github.com/shell-echo/sandbox" \
      org.opencontainers.image.version="sandbox-egress-gateway-v1" \
      io.github.shell-echo.sandbox.component="sandbox-egress-gateway-v1"

USER 65532:65532
WORKDIR /

HEALTHCHECK --interval=200ms --timeout=1s --start-period=0s --retries=15 \
	CMD ["/sandbox-egress-gateway", "healthcheck"]

ENTRYPOINT ["/sandbox-egress-gateway"]
CMD ["serve"]
