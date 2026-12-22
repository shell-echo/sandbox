# Official interactive RFB Desktop image for `desktop` slots (product-rfb.v1).
#
# Provides:
#   - TigerVNC Xvnc (:99, loopback 127.0.0.1:5900, configurable resolution,
#     -localhost yes -SecurityTypes None -AlwaysShared=1 -AcceptSetDesktopSize=0 -nolisten tcp)
#   - Lightweight XFCE4 desktop (xfwm4, xfce4-panel, xfce4-terminal, thunar, mousepad,
#     Adwaita theme, DejaVu + WenQuanYi Zen Hei CJK fonts)
#   - Full GUI Chromium on Xvnc :99 exposing container-local CDP (--remote-debugging-port=9222)
#     so Agent CDP and Human RFB share the same browser window
#   - Backward compatible with frame_capture, product-desktop.v1 (ffmpeg/xdotool),
#     and product-terminal.v1 (PTY)
#
# Preserves the locked Phase 5/6 reproducible Alpine image in profiles/desktop/image/
# untouched while offering a turnkey 60fps RFB interactive desktop image.
# Runs strictly as non-root 1000:1000, zero exposed ports, read-only rootfs compatible,
# and compatible with profiles/browser/image/chromium-seccomp.json.

ARG BASE_IMAGE=docker.io/chromedp/headless-shell@sha256:d37e2e4618c3c2616e71c17a22df2689c5c22ce526972fb759b60d009251832b
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp/sandbox-home \
    DISPLAY=:99

RUN apt-get update && apt-get install -y --no-install-recommends \
      adwaita-icon-theme \
      bash \
      ca-certificates \
      chromium \
      dbus-x11 \
      ffmpeg \
      fonts-dejavu-core \
      fonts-wqy-zenhei \
      gtk2-engines-pixbuf \
      mousepad \
      socat \
      thunar \
      tigervnc-standalone-server \
      x11-xserver-utils \
      xdotool \
      xfce4-panel \
      xfce4-session \
      xfce4-settings \
      xfce4-terminal \
      xfdesktop4 \
      xfwm4 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 sandbox \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash sandbox \
    && mkdir -p /mnt/user-data/workspace /mnt/user-data/uploads /mnt/user-data/outputs /tmp/.X11-unix \
                /etc/sandbox-xfce/xfconf/xfce-perchannel-xml /etc/sandbox-xfce/terminal \
    && printf '%s\n' \
      '<?xml version="1.0" encoding="UTF-8"?>' \
      '<channel name="xsettings" version="1.0">' \
      '  <property name="Net" type="empty">' \
      '    <property name="ThemeName" type="string" value="Adwaita"/>' \
      '    <property name="IconThemeName" type="string" value="Adwaita"/>' \
      '  </property>' \
      '  <property name="Gtk" type="empty">' \
      '    <property name="FontName" type="string" value="DejaVu Sans 10"/>' \
      '  </property>' \
      '</channel>' \
      > /etc/sandbox-xfce/xfconf/xfce-perchannel-xml/xsettings.xml \
    && printf '%s\n' \
      '<?xml version="1.0" encoding="UTF-8"?>' \
      '<channel name="xfwm4" version="1.0">' \
      '  <property name="general" type="empty">' \
      '    <property name="use_compositing" type="bool" value="false"/>' \
      '    <property name="theme" type="string" value="Default"/>' \
      '    <property name="workspace_count" type="int" value="1"/>' \
      '  </property>' \
      '</channel>' \
      > /etc/sandbox-xfce/xfconf/xfce-perchannel-xml/xfwm4.xml \
    && printf '%s\n' \
      '[Configuration]' \
      'FontName=DejaVu Sans Mono 11' \
      'ColorForeground=#18181b' \
      'ColorBackground=#fafafa' \
      'MiscDefaultGeometry=100x28' \
      'MiscMenubarDefault=FALSE' \
      > /etc/sandbox-xfce/terminal/terminalrc \
    && chown -R 1000:1000 /mnt/user-data /home/sandbox \
    && chmod 1777 /tmp/.X11-unix

COPY entrypoint.sh /usr/local/bin/desktop-rfb-entrypoint
RUN chmod 0755 /usr/local/bin/desktop-rfb-entrypoint

USER 1000:1000
WORKDIR /mnt/user-data/workspace

ENTRYPOINT ["/usr/local/bin/desktop-rfb-entrypoint"]
