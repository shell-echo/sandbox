# Lean Debian/glibc developer, data, and document runtime ("coding-data") for
# both Local Composable Workspaces and hardened production /instances
# deployments.
#
# Provides native glibc / manylinux Python wheel compatibility and preinstalled
# CLI, data, and document-processing tools without Chromium/XFCE/VNC/Jupyter
# overhead, while remaining strictly non-root (1000:1000) and ReadonlyRootfs-
# compatible.

ARG BASE_IMAGE=docker.io/library/python:3.12-slim-bookworm
ARG BASE_IMAGE_DIGEST=
FROM ${BASE_IMAGE}${BASE_IMAGE_DIGEST:+@${BASE_IMAGE_DIGEST}}

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      git \
      jq \
      nodejs \
      npm \
      ripgrep \
      sqlite3 \
      unzip \
      zip \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir \
      duckdb \
      matplotlib \
      openpyxl \
      pandas \
      pdfplumber \
      pillow \
      pypdf \
      python-docx \
      python-pptx \
      uv \
    && groupadd --gid 1000 sandbox \
    && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/sandbox --shell /bin/bash sandbox \
    && mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs \
                /mnt/projected /home/sandbox/.cache /tmp \
    && chown -R 1000:1000 /mnt/user-data /mnt/projected /home/sandbox \
    && chmod 0770 /mnt/user-data /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs \
    && chmod 0755 /home/sandbox /home/sandbox/.cache /mnt/projected

ENV HOME=/home/sandbox \
    SHELL=/bin/bash \
    TMPDIR=/tmp \
    XDG_CACHE_HOME=/home/sandbox/.cache \
    MPLCONFIGDIR=/tmp/matplotlib \
    PIP_CACHE_DIR=/home/sandbox/.cache/pip \
    UV_CACHE_DIR=/home/sandbox/.cache/uv \
    NPM_CONFIG_CACHE=/home/sandbox/.cache/npm \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 1000:1000
WORKDIR /mnt/user-data/workspace

CMD ["/bin/sh", "-c", "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"]
