# Optional, default-disabled JupyterLab capability profile.
# Runs strictly as non-root 1000:1000 on a read-only rootfs with --cap-drop ALL,
# no-new-privileges, Docker default seccomp (never unconfined), and NetworkMode=none,
# exposing HTTP/WebSocket strictly over /run/sandbox-cap/cap.sock to the
# authenticated host UDS Gateway.

ARG BASE_IMAGE=docker.io/library/python:3.12-slim-bookworm
FROM ${BASE_IMAGE}

ARG JUPYTERLAB_VERSION=4.3.5
ARG JUPYTER_SERVER_VERSION=2.15.0
ARG IPYKERNEL_VERSION=6.29.5

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/sandbox \
    JUPYTER_CONFIG_DIR=/home/sandbox/.jupyter \
    JUPYTER_DATA_DIR=/home/sandbox/.local/share/jupyter \
    JUPYTER_RUNTIME_DIR=/tmp/jupyter-runtime \
    IPYTHONDIR=/home/sandbox/.ipython \
    XDG_CACHE_HOME=/home/sandbox/.cache

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      git \
      tini \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir \
         "jupyterlab==${JUPYTERLAB_VERSION}" \
         "jupyter-server==${JUPYTER_SERVER_VERSION}" \
         "ipykernel==${IPYKERNEL_VERSION}" \
    && groupadd --gid 1000 sandbox \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash sandbox \
    && mkdir -p \
         /mnt/user-data \
         /run/sandbox-cap \
         /home/sandbox/.jupyter \
         /home/sandbox/.ipython \
         /home/sandbox/.local/share/jupyter \
         /home/sandbox/.cache \
    && chown -R 1000:1000 /mnt/user-data /run/sandbox-cap /home/sandbox

COPY entrypoint.sh /usr/local/bin/sandbox-jupyter-entrypoint
RUN chmod 0755 /usr/local/bin/sandbox-jupyter-entrypoint

USER 1000:1000
WORKDIR /mnt/user-data

ENTRYPOINT ["/usr/local/bin/sandbox-jupyter-entrypoint"]
