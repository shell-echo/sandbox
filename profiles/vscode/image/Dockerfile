# Optional, default-disabled VS Code Web IDE (code-server) capability profile.
# Runs strictly as non-root 1000:1000 on a read-only rootfs with --cap-drop ALL,
# no-new-privileges, Docker default seccomp (never unconfined), and NetworkMode=none,
# exposing HTTP/WebSocket strictly over /run/sandbox-cap/cap.sock to the
# authenticated host UDS Gateway.

ARG BASE_IMAGE=docker.io/library/debian:bookworm-slim
FROM ${BASE_IMAGE}

ARG TARGETARCH
ARG CODE_SERVER_VERSION=4.96.4

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/home/sandbox \
    XDG_CONFIG_HOME=/home/sandbox/.config \
    XDG_DATA_HOME=/home/sandbox/.local/share \
    XDG_CACHE_HOME=/home/sandbox/.cache \
    CS_DISABLE_GETTING_STARTED_OVERRIDE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      git \
      openssh-client \
      ripgrep \
      tar \
      tini \
    && rm -rf /var/lib/apt/lists/* \
    && arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "${arch}" in \
         amd64|arm64) ;; \
         *) echo "unsupported architecture: ${arch}" >&2; exit 1 ;; \
       esac \
    && curl -fsSL "https://github.com/coder/code-server/releases/download/v${CODE_SERVER_VERSION}/code-server-${CODE_SERVER_VERSION}-linux-${arch}.tar.gz" \
         -o /tmp/code-server.tar.gz \
    && mkdir -p /opt/code-server \
    && tar -xzf /tmp/code-server.tar.gz -C /opt/code-server --strip-components=1 \
    && rm -f /tmp/code-server.tar.gz \
    && ln -sf /opt/code-server/bin/code-server /usr/local/bin/code-server \
    && groupadd --gid 1000 sandbox \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash sandbox \
    && mkdir -p \
         /mnt/user-data \
         /run/sandbox-cap \
         /home/sandbox/.config \
         /home/sandbox/.local/share \
         /home/sandbox/.cache \
    && chown -R 1000:1000 /mnt/user-data /run/sandbox-cap /home/sandbox

COPY entrypoint.sh /usr/local/bin/sandbox-vscode-entrypoint
COPY readonly_viewer.mjs /usr/local/lib/sandbox-vscode-readonly/readonly_viewer.mjs
RUN chmod 0755 /usr/local/bin/sandbox-vscode-entrypoint \
    && chmod 0644 /usr/local/lib/sandbox-vscode-readonly/readonly_viewer.mjs

USER 1000:1000
WORKDIR /mnt/user-data

ENTRYPOINT ["/usr/local/bin/sandbox-vscode-entrypoint"]
