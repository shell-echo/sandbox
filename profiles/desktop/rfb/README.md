# Interactive RFB Desktop Profile (`profiles/desktop/rfb`)

Official turnkey interactive Linux desktop image for `desktop` slots using native 60fps TigerVNC RFB (`product-rfb.v1`), lightweight XFCE4, and full GUI Chromium sharing container-local CDP (`127.0.0.1:9222`).

> Note: The locked reproducible Phase 5/6 Alpine image in `profiles/desktop/image/` remains untouched.

## Build

```bash
docker build -t sandbox/desktop-rfb:local profiles/desktop/rfb
```

## Configuration (`sandbox serve`)

```toml
[composable.live]
enabled = true
rfb_enabled = true

[capabilities.desktop]
enabled = true
image = "sandbox/desktop-rfb:local"
command = ["/usr/local/bin/desktop-rfb-entrypoint"]
[capabilities.desktop.env]
DESKTOP_GEOMETRY = "1920x1080"
DESKTOP_ENABLE_BROWSER = "1"
```

## Security Posture

- Runs strictly as non-root `1000:1000`.
- Zero `EXPOSE` / zero host ports; `Xvnc` binds exclusively to `127.0.0.1:5900` (`-localhost yes -nolisten tcp -AcceptSetDesktopSize=0`).
- Compatible with `--read-only` root filesystem (`--tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777`) and `profiles/browser/image/chromium-seccomp.json`.
- Compatible with `product-rfb.v1`, `product-terminal.v1`, `product-desktop.v1`, and `frame_capture`.
