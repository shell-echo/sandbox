# Lightweight Agent CLI base image ("coding-dev") for Local Composable
# Workspaces. Packs everyday in-process CLI developer tools (bash, git, curl,
# jq, ripgrep, Python 3, Node.js/npm) into a lean non-root Alpine image while
# leaving heavy daemon capabilities (browser, desktop, vscode, jupyter) as
# on-demand plug-in slots sharing /mnt/user-data.

ARG BASE_IMAGE=docker.io/library/alpine:3.24
ARG BASE_IMAGE_DIGEST=
FROM ${BASE_IMAGE}${BASE_IMAGE_DIGEST:+@${BASE_IMAGE_DIGEST}}

RUN apk add --no-cache \
      bash \
      ca-certificates \
      curl \
      git \
      jq \
      nodejs \
      npm \
      python3 \
      py3-pip \
      ripgrep \
    && addgroup -g 1000 sandbox \
    && adduser -D -u 1000 -G sandbox -h /home/sandbox -s /bin/bash sandbox \
    && mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs \
                /mnt/projected /home/sandbox/.cache /tmp \
    && chown -R 1000:1000 /mnt/user-data /mnt/projected /home/sandbox \
    && chmod 0770 /mnt/user-data /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs \
    && chmod 0755 /mnt/projected /home/sandbox /home/sandbox/.cache

ENV HOME=/home/sandbox \
    SHELL=/bin/bash \
    TMPDIR=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 1000:1000
WORKDIR /mnt/user-data/workspace

CMD ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
