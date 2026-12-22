# `@shell-echo/sandbox-viewer`

Official zero-CDN, framework-agnostic `<sandbox-viewer>` Web Component for live Sandbox streams:

- **`product-rfb.v1`**: Locally bundled noVNC RFB canvas (60fps `scaleViewport`, hardware-scaled single cursor, clipboard eventing, CJK/Unicode text input, 0ms `readOnly <-> viewOnly` toggle without reconnecting).
- **`product-desktop.v1` / `product-browser-live.v1`**: WebRTC VP8 `<video>` + DataChannel fallback.
- **`product-terminal.v1`**: Locally bundled `@xterm/xterm` + `FitAddon` interactive PTY terminal.

Encapsulated in an Open Shadow DOM with zero external CDN dependencies and safe SSR/Node.js imports.

## Usage

```html
<script type="module">
  import "@shell-echo/sandbox-viewer";

  const viewer = document.querySelector("sandbox-viewer");
  viewer.addEventListener("sandbox-state", (e) => console.log("state:", e.detail));
  viewer.addEventListener("sandbox-revoked", (e) => console.warn("revoked:", e.detail));
  viewer.addEventListener("sandbox-metrics", (e) => console.log("metrics:", e.detail));
  viewer.addEventListener("sandbox-clipboard", (e) => console.log("clipboard:", e.detail));

  // Assign a standard ConnectionGrant from POST /composable/workspaces/:id/slots/:slot/connections
  viewer.grant = grant;
</script>

<sandbox-viewer theme="auto" style="width: 100%; height: 640px;"></sandbox-viewer>
```

## Public API

- **Properties / Attributes**: `grant`, `readOnly` (`read-only`), `theme` (`"light" | "dark" | "auto"`), `requireTLS` (`require-tls`), `clipboardSync` (`clipboard-sync`, opt-in default `false`).
- **Methods**: `connect(grant?)`, `disconnect()`, `sendText(text)`, `requestResync()`, `enterFullscreen()`, `exitFullscreen()`, `focusInput()`.
- **Events** (`bubbles: true, composed: true`): `sandbox-state`, `sandbox-revoked`, `sandbox-metrics`, `sandbox-clipboard`.
