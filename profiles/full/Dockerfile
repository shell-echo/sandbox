# Lean composite "full" sandbox profile (Coding + Browser + Desktop X11).
# Intentionally omits heavy VS Code Server and Jupyter bloat while providing
# Python 3, Node.js, headless Chromium (CDP), Xvfb/Openbox/FFmpeg, and the
# standard /mnt/user-data/{workspace,uploads,outputs} workspace layout.
# Runs strictly as non-root 1000:1000 and is compatible with
# profiles/browser/image/chromium-seccomp.json (no seccomp=unconfined needed).

ARG BASE_IMAGE=docker.io/chromedp/headless-shell:latest
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/home/sandbox \
    DISPLAY=:99

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      ffmpeg \
      fonts-wqy-zenhei \
      git \
      nodejs \
      npm \
      openbox \
      python3 \
      python3-pip \
      python3-venv \
      socat \
      x11-xserver-utils \
      xdotool \
      xvfb \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 sandbox \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash sandbox \
    && mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs /tmp/.X11-unix \
    && chown -R 1000:1000 /mnt/user-data /home/sandbox \
    && chmod 1777 /tmp/.X11-unix

COPY entrypoint.sh /usr/local/bin/sandbox-full-entrypoint
RUN chmod 0755 /usr/local/bin/sandbox-full-entrypoint

USER 1000:1000
WORKDIR /mnt/user-data/workspace

ENTRYPOINT ["/usr/local/bin/sandbox-full-entrypoint"]
