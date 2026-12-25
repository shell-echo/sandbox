// virtual-xterm-css:virtual:xterm-css
var virtual_xterm_css_default = `/**
 * Copyright (c) 2014 The xterm.js authors. All rights reserved.
 * Copyright (c) 2012-2013, Christopher Jeffrey (MIT License)
 * https://github.com/chjj/term.js
 * @license MIT
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 *
 * Originally forked from (with the author's permission):
 *   Fabrice Bellard's javascript vt100 for jslinux:
 *   http://bellard.org/jslinux/
 *   Copyright (c) 2011 Fabrice Bellard
 *   The original design remains. The terminal itself
 *   has been extended to include xterm CSI codes, among
 *   other features.
 */

/**
 *  Default styles for xterm.js
 */

.xterm {
    cursor: text;
    position: relative;
    user-select: none;
    -ms-user-select: none;
    -webkit-user-select: none;
}

.xterm.focus,
.xterm:focus {
    outline: none;
}

.xterm .xterm-helpers {
    position: absolute;
    top: 0;
    /**
     * The z-index of the helpers must be higher than the canvases in order for
     * IMEs to appear on top.
     */
    z-index: 5;
}

.xterm .xterm-helper-textarea {
    padding: 0;
    border: 0;
    margin: 0;
    /* Move textarea out of the screen to the far left, so that the cursor is not visible */
    position: absolute;
    opacity: 0;
    left: -9999em;
    top: 0;
    width: 0;
    height: 0;
    z-index: -5;
    /** Prevent wrapping so the IME appears against the textarea at the correct position */
    white-space: nowrap;
    overflow: hidden;
    resize: none;
}

.xterm .composition-view {
    /* TODO: Composition position got messed up somewhere */
    background: #000;
    color: #FFF;
    display: none;
    position: absolute;
    white-space: nowrap;
    z-index: 1;
}

.xterm .composition-view.active {
    display: block;
}

.xterm .xterm-viewport {
    /* On OS X this is required in order for the scroll bar to appear fully opaque */
    background-color: #000;
    overflow-y: scroll;
    cursor: default;
    position: absolute;
    right: 0;
    left: 0;
    top: 0;
    bottom: 0;
}

.xterm .xterm-screen {
    position: relative;
}

.xterm .xterm-screen canvas {
    position: absolute;
    left: 0;
    top: 0;
}

.xterm-char-measure-element {
    display: inline-block;
    visibility: hidden;
    position: absolute;
    top: 0;
    left: -9999em;
    line-height: normal;
}

.xterm.enable-mouse-events {
    /* When mouse events are enabled (eg. tmux), revert to the standard pointer cursor */
    cursor: default;
}

.xterm.xterm-cursor-pointer,
.xterm .xterm-cursor-pointer {
    cursor: pointer;
}

.xterm.column-select.focus {
    /* Column selection mode */
    cursor: crosshair;
}

.xterm .xterm-accessibility:not(.debug),
.xterm .xterm-message {
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    right: 0;
    z-index: 10;
    color: transparent;
    pointer-events: none;
}

.xterm .xterm-accessibility-tree:not(.debug) *::selection {
  color: transparent;
}

.xterm .xterm-accessibility-tree {
  font-family: monospace;
  user-select: text;
  white-space: pre;
}

.xterm .xterm-accessibility-tree > div {
  transform-origin: left;
  width: fit-content;
}

.xterm .live-region {
    position: absolute;
    left: -9999px;
    width: 1px;
    height: 1px;
    overflow: hidden;
}

.xterm-dim {
    /* Dim should not apply to background, so the opacity of the foreground color is applied
     * explicitly in the generated class and reset to 1 here */
    opacity: 1 !important;
}

.xterm-underline-1 { text-decoration: underline; }
.xterm-underline-2 { text-decoration: double underline; }
.xterm-underline-3 { text-decoration: wavy underline; }
.xterm-underline-4 { text-decoration: dotted underline; }
.xterm-underline-5 { text-decoration: dashed underline; }

.xterm-overline {
    text-decoration: overline;
}

.xterm-overline.xterm-underline-1 { text-decoration: overline underline; }
.xterm-overline.xterm-underline-2 { text-decoration: overline double underline; }
.xterm-overline.xterm-underline-3 { text-decoration: overline wavy underline; }
.xterm-overline.xterm-underline-4 { text-decoration: overline dotted underline; }
.xterm-overline.xterm-underline-5 { text-decoration: overline dashed underline; }

.xterm-strikethrough {
    text-decoration: line-through;
}

.xterm-screen .xterm-decoration-container .xterm-decoration {
	z-index: 6;
	position: absolute;
}

.xterm-screen .xterm-decoration-container .xterm-decoration.xterm-decoration-top-layer {
	z-index: 7;
}

.xterm-decoration-overview-ruler {
    z-index: 8;
    position: absolute;
    top: 0;
    right: 0;
    pointer-events: none;
}

.xterm-decoration-top {
    z-index: 2;
    position: relative;
}



/* Derived from vs/base/browser/ui/scrollbar/media/scrollbar.css */

/* xterm.js customization: Override xterm's cursor style */
.xterm .xterm-scrollable-element > .scrollbar {
    cursor: default;
}

/* Arrows */
.xterm .xterm-scrollable-element > .scrollbar > .scra {
	cursor: pointer;
	font-size: 11px !important;
}

.xterm .xterm-scrollable-element > .visible {
	opacity: 1;

	/* Background rule added for IE9 - to allow clicks on dom node */
	background:rgba(0,0,0,0);

	transition: opacity 100ms linear;
	/* In front of peek view */
	z-index: 11;
}
.xterm .xterm-scrollable-element > .invisible {
	opacity: 0;
	pointer-events: none;
}
.xterm .xterm-scrollable-element > .invisible.fade {
	transition: opacity 800ms linear;
}

/* Scrollable Content Inset Shadow */
.xterm .xterm-scrollable-element > .shadow {
	position: absolute;
	display: none;
}
.xterm .xterm-scrollable-element > .shadow.top {
	display: block;
	top: 0;
	left: 3px;
	height: 3px;
	width: 100%;
	box-shadow: var(--vscode-scrollbar-shadow, #000) 0 6px 6px -6px inset;
}
.xterm .xterm-scrollable-element > .shadow.left {
	display: block;
	top: 3px;
	left: 0;
	height: 100%;
	width: 3px;
	box-shadow: var(--vscode-scrollbar-shadow, #000) 6px 0 6px -6px inset;
}
.xterm .xterm-scrollable-element > .shadow.top-left-corner {
	display: block;
	top: 0;
	left: 0;
	height: 3px;
	width: 3px;
}
.xterm .xterm-scrollable-element > .shadow.top.left {
	box-shadow: var(--vscode-scrollbar-shadow, #000) 6px 0 6px -6px inset;
}
`;

// src/types.ts
var PROTOCOL_RFB = "product-rfb.v1";
var PROTOCOL_DESKTOP = "product-desktop.v1";
var PROTOCOL_BROWSER_LIVE = "product-browser-live.v1";
var PROTOCOL_TERMINAL = "product-terminal.v1";
var TICKET_SUBPROTOCOL_PREFIX = "product-ticket.";
var DESKTOP_CONTROL_CHANNEL = "product-desktop-control.v1";
var BROWSER_CONTROL_CHANNEL = "product-browser-control.v1";

// src/security.ts
function isLoopbackHost(hostname) {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (normalized === "localhost" || normalized === "::1" || normalized === "0:0:0:0:0:0:0:1") {
    return true;
  }
  const parts = normalized.split(".");
  if (parts.length !== 4) {
    return false;
  }
  const octets = parts.map((p) => /^\d{1,3}$/.test(p) ? Number(p) : -1);
  return octets[0] === 127 && octets.every((n) => n >= 0 && n <= 255);
}
function normalizeProtocol(raw) {
  const p = raw.trim();
  switch (p) {
    case PROTOCOL_RFB:
    case PROTOCOL_DESKTOP:
    case PROTOCOL_BROWSER_LIVE:
    case PROTOCOL_TERMINAL:
      return p;
    default:
      throw new Error(`Unsupported sandbox protocol_profile: ${sanitizeReason(p, "unknown")}`);
  }
}
function validateGatewayURI(uri, transport, requireTLS) {
  const trimmed = uri.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid gateway_uri");
  }
  if (parsed.username || parsed.password) {
    throw new Error("gateway_uri must not contain embedded credentials");
  }
  if (transport === "ws") {
    if (parsed.protocol !== "wss:" && parsed.protocol !== "ws:") {
      throw new Error("Invalid WebSocket gateway_uri (expected ws: or wss:)");
    }
    if (parsed.protocol === "ws:" && (requireTLS || !isLoopbackHost(parsed.hostname))) {
      throw new Error(`Refusing cleartext ws: to non-loopback or TLS-required host ${parsed.hostname}`);
    }
  } else {
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("Invalid HTTP gateway_uri (expected http: or https:)");
    }
    if (parsed.protocol === "http:" && (requireTLS || !isLoopbackHost(parsed.hostname))) {
      throw new Error(`Refusing cleartext http: to non-loopback or TLS-required host ${parsed.hostname}`);
    }
  }
  return trimmed;
}
function sanitizeReason(raw, fallback) {
  if (typeof raw !== "string") {
    return fallback;
  }
  const cleaned = raw.replace(/product-ticket\.[A-Za-z0-9._~-]+/gi, "product-ticket.[redacted]").replace(/Ticket\s+[A-Za-z0-9._~-]+/gi, "Ticket [redacted]").replace(/[\r\n\t\x00-\x1f\x7f]+/g, " ").trim();
  if (!cleaned) {
    return fallback;
  }
  return cleaned.length > 120 ? cleaned.slice(0, 120) : cleaned;
}
function isRevocationCloseCode(code) {
  return code === 1008 || code === 4401 || code === 4403;
}

// src/rfb-driver.ts
var MAX_SEND_TEXT_CHARS = 4096;
var METRICS_POLL_MS = 5e3;
function backgroundForTheme(theme) {
  if (theme === "dark") {
    return "#09090b";
  }
  if (theme === "light") {
    return "#f4f4f5";
  }
  if (typeof globalThis.matchMedia === "function" && globalThis.matchMedia("(prefers-color-scheme: dark)").matches) {
    return "#09090b";
  }
  return "#f4f4f5";
}
function keysymForCodePoint(cp) {
  if (cp === 10 || cp === 13) {
    return 65293;
  }
  if (cp === 9) {
    return 65289;
  }
  if (cp === 8) {
    return 65288;
  }
  if (cp >= 32 && cp <= 126) {
    return cp;
  }
  if (cp >= 160 && cp <= 1114111) {
    return 16777216 | cp;
  }
  return null;
}
async function createRFBDriver(opts) {
  let readOnly = opts.readOnly;
  let clipboardSync = opts.clipboardSync;
  let disposed = false;
  let lastCloseCode;
  let lastCloseReason = "";
  let resizeObserver = null;
  let metricsTimer = null;
  let reapplyNativeCursor = null;
  let connectStartedAt = Date.now();
  let initialRttMs = null;
  opts.callbacks.onState("connecting");
  const rfbOptions = {
    wsProtocols: [PROTOCOL_RFB, `${TICKET_SUBPROTOCOL_PREFIX}${opts.ticket}`],
    shared: true
  };
  let rfb;
  try {
    if (opts.factories?.createRFB) {
      rfb = await opts.factories.createRFB(opts.container, opts.gatewayURI, rfbOptions);
    } else {
      const mod = await import("./chunks/rfb-4VMRJCJ2.js");
      const RFB = mod.default;
      rfb = new RFB(opts.container, opts.gatewayURI, rfbOptions);
    }
  } catch (err) {
    const msg = sanitizeReason(err instanceof Error ? err.message : String(err), "failed to initialize RFB client");
    opts.callbacks.onState("failed", msg, "unavailable");
    throw err;
  }
  const rawWS = rfb._sock?._websocket;
  if (rawWS && typeof rawWS.addEventListener === "function") {
    rawWS.addEventListener("close", (ev) => {
      lastCloseCode = ev.code;
      lastCloseReason = sanitizeReason(ev.reason, "");
    });
  }
  if (rfb._cursor && typeof document !== "undefined" && typeof document.createElement === "function") {
    const srcCanvas = document.createElement("canvas");
    const dstCanvas = document.createElement("canvas");
    let lastCursor = null;
    const setCursorCSS = (cssValue) => {
      if (rfb._canvas) {
        rfb._canvas.style.cursor = cssValue;
      }
      opts.container.style.cursor = cssValue;
    };
    const buildFallbackArrowCSS = (scale) => {
      const sz = Math.max(12, Math.min(24, Math.round(22 * scale)));
      dstCanvas.width = sz;
      dstCanvas.height = sz;
      const ctx = dstCanvas.getContext("2d");
      if (!ctx) {
        return "default";
      }
      ctx.setTransform(sz / 22, 0, 0, sz / 22, 0, 0);
      ctx.clearRect(0, 0, 22, 22);
      ctx.beginPath();
      ctx.moveTo(3, 2);
      ctx.lineTo(3, 18);
      ctx.lineTo(7.5, 14);
      ctx.lineTo(10.8, 20);
      ctx.lineTo(13.1, 18.8);
      ctx.lineTo(9.8, 12.8);
      ctx.lineTo(16, 12.8);
      ctx.closePath();
      ctx.fillStyle = "#ffffff";
      ctx.strokeStyle = "#09090b";
      ctx.lineWidth = 1.6;
      ctx.lineJoin = "round";
      ctx.fill();
      ctx.stroke();
      const hx = Math.max(1, Math.round(3 * sz / 22));
      const hy = Math.max(1, Math.round(2 * sz / 22));
      return `url("${dstCanvas.toDataURL("image/png")}") ${hx} ${hy}, default`;
    };
    const applyNativeScaledCursor = (rgba, hotx, hoty, w, h) => {
      if (readOnly) {
        setCursorCSS("default");
        return;
      }
      const rawScale = Number(rfb._display?.scale) || 1;
      const scale = Math.max(0.5, Math.min(1, rawScale));
      if (!w || !h || !rgba || rgba.length < w * h * 4) {
        lastCursor = null;
        setCursorCSS(buildFallbackArrowCSS(scale));
        return;
      }
      const copy = new Uint8ClampedArray(rgba);
      let hasOpaque = false;
      for (let i = 3; i < copy.length; i += 4) {
        if (copy[i] > 16) {
          hasOpaque = true;
          break;
        }
      }
      if (!hasOpaque) {
        lastCursor = null;
        setCursorCSS(buildFallbackArrowCSS(scale));
        return;
      }
      lastCursor = { rgba: copy, hotx, hoty, w, h };
      const sw = Math.max(12, Math.min(32, Math.round(w * scale)));
      const sh = Math.max(12, Math.min(32, Math.round(h * scale)));
      const shotx = Math.min(sw - 1, Math.max(0, Math.round(hotx * sw / w)));
      const shoty = Math.min(sh - 1, Math.max(0, Math.round(hoty * sh / h)));
      srcCanvas.width = w;
      srcCanvas.height = h;
      const sctx = srcCanvas.getContext("2d");
      const dctx = dstCanvas.getContext("2d");
      if (!sctx || !dctx || typeof ImageData === "undefined") {
        setCursorCSS(buildFallbackArrowCSS(scale));
        return;
      }
      sctx.clearRect(0, 0, w, h);
      sctx.putImageData(new ImageData(copy, w, h), 0, 0);
      dstCanvas.width = sw;
      dstCanvas.height = sh;
      dctx.setTransform(1, 0, 0, 1, 0, 0);
      dctx.clearRect(0, 0, sw, sh);
      dctx.imageSmoothingEnabled = true;
      dctx.imageSmoothingQuality = "high";
      dctx.drawImage(srcCanvas, 0, 0, w, h, 0, 0, sw, sh);
      setCursorCSS(`url("${dstCanvas.toDataURL("image/png")}") ${shotx} ${shoty}, default`);
    };
    rfb._cursor.attach = () => {
    };
    rfb._cursor.detach = () => {
    };
    rfb._cursor.move = () => {
    };
    rfb._cursor.change = applyNativeScaledCursor;
    rfb._cursor.clear = () => applyNativeScaledCursor(null, 0, 0, 0, 0);
    reapplyNativeCursor = () => {
      if (lastCursor) {
        applyNativeScaledCursor(lastCursor.rgba, lastCursor.hotx, lastCursor.hoty, lastCursor.w, lastCursor.h);
      } else {
        applyNativeScaledCursor(null, 0, 0, 0, 0);
      }
    };
    reapplyNativeCursor();
    if (typeof ResizeObserver !== "undefined") {
      let lastAppliedScale = 0;
      resizeObserver = new ResizeObserver(() => {
        const nextScale = Math.max(0.5, Math.min(1, Number(rfb._display?.scale) || 1));
        if (Math.abs(nextScale - lastAppliedScale) >= 0.03) {
          lastAppliedScale = nextScale;
          reapplyNativeCursor?.();
        }
      });
      resizeObserver.observe(opts.container);
    }
  }
  rfb.scaleViewport = true;
  rfb.resizeSession = false;
  rfb.clipViewport = false;
  rfb.showDotCursor = false;
  rfb.qualityLevel = 8;
  rfb.compressionLevel = 2;
  rfb.background = backgroundForTheme(opts.theme);
  rfb.viewOnly = readOnly;
  const emitMetrics = () => {
    if (disposed) {
      return;
    }
    const w = Number(rfb._fbWidth || rfb._canvas?.width || 0);
    const h = Number(rfb._fbHeight || rfb._canvas?.height || 0);
    opts.callbacks.onMetrics({
      protocol: PROTOCOL_RFB,
      resolution: w > 0 && h > 0 ? { width: w, height: h } : null,
      rttMs: initialRttMs
    });
  };
  const onConnect = () => {
    if (disposed) {
      return;
    }
    initialRttMs = Math.max(0, Date.now() - connectStartedAt);
    opts.callbacks.onState("connected");
    emitMetrics();
    metricsTimer = setInterval(emitMetrics, METRICS_POLL_MS);
  };
  const onDisconnect = (evt) => {
    if (disposed) {
      return;
    }
    if (metricsTimer) {
      clearInterval(metricsTimer);
      metricsTimer = null;
    }
    if (resizeObserver) {
      resizeObserver.disconnect();
      resizeObserver = null;
    }
    const clean = Boolean(evt.detail?.clean);
    if (isRevocationCloseCode(lastCloseCode)) {
      const reason = lastCloseReason || "session revoked";
      opts.callbacks.onState("revoked", reason, "revoked");
      opts.callbacks.onRevoked(reason);
      return;
    }
    const reasonText = lastCloseReason || (clean ? "closed" : "connection lost");
    opts.callbacks.onState("disconnected", reasonText, clean ? "normal" : "network");
  };
  const onSecurityFailure = (evt) => {
    if (disposed) {
      return;
    }
    const reason = sanitizeReason(evt.detail?.reason, "RFB security handshake failed");
    opts.callbacks.onState("revoked", reason, "revoked");
    opts.callbacks.onRevoked(reason);
  };
  const onClipboard = (evt) => {
    if (disposed || readOnly) {
      return;
    }
    const text = typeof evt.detail?.text === "string" ? evt.detail.text : "";
    if (!text) {
      return;
    }
    opts.callbacks.onClipboard({ text, direction: "remote" });
    if (clipboardSync && typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).catch(() => {
      });
    }
  };
  rfb.addEventListener("connect", onConnect);
  rfb.addEventListener("disconnect", onDisconnect);
  rfb.addEventListener("securityfailure", onSecurityFailure);
  rfb.addEventListener("clipboard", onClipboard);
  return {
    protocol: PROTOCOL_RFB,
    setReadOnly(nextReadOnly) {
      readOnly = nextReadOnly;
      rfb.viewOnly = nextReadOnly;
      if (nextReadOnly) {
        try {
          rfb.clipboardPasteFrom("");
        } catch {
        }
      }
      reapplyNativeCursor?.();
    },
    setTheme(theme) {
      rfb.background = backgroundForTheme(theme);
    },
    sendText(text) {
      if (disposed || readOnly || !text) {
        return;
      }
      const bounded = text.length > MAX_SEND_TEXT_CHARS ? text.slice(0, MAX_SEND_TEXT_CHARS) : text;
      for (const ch of bounded) {
        const cp = ch.codePointAt(0);
        if (cp === void 0) {
          continue;
        }
        const keysym = keysymForCodePoint(cp);
        if (keysym !== null) {
          rfb.sendKey(keysym, null, true);
          rfb.sendKey(keysym, null, false);
        }
      }
    },
    requestResync() {
      if (disposed) {
        return;
      }
      if (rfb._display?.autoscale && opts.container.clientWidth > 0 && opts.container.clientHeight > 0) {
        rfb._display.autoscale(opts.container.clientWidth, opts.container.clientHeight);
      }
      emitMetrics();
    },
    focusInput() {
      if (!disposed && !readOnly) {
        rfb.focus();
      }
    },
    disconnect() {
      if (disposed) {
        return;
      }
      disposed = true;
      if (metricsTimer) {
        clearInterval(metricsTimer);
        metricsTimer = null;
      }
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
      rfb.removeEventListener("connect", onConnect);
      rfb.removeEventListener("disconnect", onDisconnect);
      rfb.removeEventListener("securityfailure", onSecurityFailure);
      rfb.removeEventListener("clipboard", onClipboard);
      try {
        rfb.disconnect();
      } catch {
      }
    }
  };
}

// src/terminal-driver.ts
var WS_OPEN = 1;
var MIN_COLS = 20;
var MAX_COLS = 500;
var MIN_ROWS = 5;
var MAX_ROWS = 200;
function xtermThemeColors(theme) {
  const isDark = theme === "dark" || theme === "auto" && typeof globalThis.matchMedia === "function" && globalThis.matchMedia("(prefers-color-scheme: dark)").matches;
  if (isDark) {
    return {
      background: "#09090b",
      foreground: "#fafafa",
      cursor: "#fafafa",
      selectionBackground: "#3f3f46"
    };
  }
  return {
    background: "#fafafa",
    foreground: "#18181b",
    cursor: "#18181b",
    selectionBackground: "#d4d4d8"
  };
}
async function createTerminalDriver(opts) {
  let readOnly = opts.readOnly;
  let disposed = false;
  let resizeObserver = null;
  let term = null;
  let fitAddon = null;
  let dataDisposable = null;
  let ws = null;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const connectStartedAt = Date.now();
  opts.callbacks.onState("connecting");
  if (opts.factories?.createTerminal) {
    const created = await opts.factories.createTerminal(opts.theme);
    term = created.term;
    fitAddon = created.fitAddon;
  } else {
    const [xtermMod, fitMod] = await Promise.all([
      import("./chunks/xterm-RT7A44QW.js"),
      import("./chunks/addon-fit-FO6RTFBU.js")
    ]);
    const TerminalCtor = xtermMod.Terminal ?? xtermMod.default?.Terminal;
    const FitCtor = fitMod.FitAddon ?? fitMod.default?.FitAddon;
    if (!TerminalCtor || !FitCtor) {
      throw new Error("Failed to load bundled xterm.js runtime");
    }
    const inst = new TerminalCtor({
      cursorBlink: !readOnly,
      fontFamily: 'ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace',
      fontSize: 13,
      theme: xtermThemeColors(opts.theme)
    });
    const fit = new FitCtor();
    inst.loadAddon(fit);
    inst.open(opts.container);
    try {
      fit.fit();
    } catch {
    }
    term = inst;
    fitAddon = fit;
  }
  const sendResize = () => {
    if (disposed || readOnly || !ws || ws.readyState !== WS_OPEN || !term) {
      return;
    }
    const cols = Math.max(MIN_COLS, Math.min(MAX_COLS, Math.trunc(term.cols || 80)));
    const rows = Math.max(MIN_ROWS, Math.min(MAX_ROWS, Math.trunc(term.rows || 24)));
    try {
      ws.send(JSON.stringify({ type: "resize", cols, rows }));
    } catch {
    }
  };
  dataDisposable = term.onData((data) => {
    if (disposed || readOnly || !ws || ws.readyState !== WS_OPEN || !data) {
      return;
    }
    ws.send(encoder.encode(data));
  });
  if (typeof ResizeObserver !== "undefined") {
    resizeObserver = new ResizeObserver(() => {
      if (disposed || !fitAddon) {
        return;
      }
      try {
        fitAddon.fit();
      } catch {
      }
      sendResize();
    });
    resizeObserver.observe(opts.container);
  }
  const wsFactory = opts.factories?.createWebSocket ?? ((url, protocols) => {
    const Ctor = globalThis.WebSocket;
    if (!Ctor) {
      throw new Error("WebSocket is not available in this runtime");
    }
    return new Ctor(url, protocols);
  });
  ws = wsFactory(opts.gatewayURI, [
    PROTOCOL_TERMINAL,
    `${TICKET_SUBPROTOCOL_PREFIX}${opts.ticket}`
  ]);
  ws.binaryType = "arraybuffer";
  ws.onopen = () => {
    if (disposed) {
      return;
    }
    opts.callbacks.onState("connected");
    sendResize();
    opts.callbacks.onMetrics({
      protocol: PROTOCOL_TERMINAL,
      resolution: term ? { width: term.cols, height: term.rows } : null,
      rttMs: Math.max(0, Date.now() - connectStartedAt)
    });
  };
  ws.onmessage = (event) => {
    if (disposed || !term) {
      return;
    }
    const data = event.data;
    if (data instanceof ArrayBuffer) {
      term.write(decoder.decode(new Uint8Array(data), { stream: true }));
    } else if (data instanceof Uint8Array) {
      term.write(decoder.decode(data, { stream: true }));
    } else if (typeof data === "string") {
      term.write(data);
    }
  };
  ws.onclose = (event) => {
    if (disposed) {
      return;
    }
    const code = event?.code ?? 1e3;
    const reason = sanitizeReason(event?.reason, `ws close ${code}`);
    if (isRevocationCloseCode(code)) {
      opts.callbacks.onState("revoked", reason, "revoked");
      opts.callbacks.onRevoked(reason);
      return;
    }
    opts.callbacks.onState("disconnected", reason, code === 1e3 ? "normal" : "network");
  };
  ws.onerror = () => {
    if (disposed) {
      return;
    }
    opts.callbacks.onState("failed", "terminal websocket error", "network");
  };
  return {
    protocol: PROTOCOL_TERMINAL,
    setReadOnly(nextReadOnly) {
      readOnly = nextReadOnly;
      if (!nextReadOnly) {
        sendResize();
      }
    },
    setTheme(_theme) {
    },
    sendText(text) {
      if (disposed || readOnly || !text || !ws || ws.readyState !== WS_OPEN) {
        return;
      }
      ws.send(encoder.encode(text));
    },
    requestResync() {
      if (disposed || !fitAddon) {
        return;
      }
      try {
        fitAddon.fit();
      } catch {
      }
      sendResize();
    },
    focusInput() {
      if (!disposed && !readOnly && term) {
        term.focus();
      }
    },
    disconnect() {
      if (disposed) {
        return;
      }
      disposed = true;
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
      if (dataDisposable) {
        dataDisposable.dispose();
        dataDisposable = null;
      }
      if (ws) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onclose = null;
        ws.onerror = null;
        try {
          ws.close(1e3, "client disconnect");
        } catch {
        }
        ws = null;
      }
      if (term) {
        try {
          term.dispose();
        } catch {
        }
        term = null;
      }
      fitAddon = null;
    }
  };
}

// src/webrtc-driver.ts
var ICE_GATHER_TIMEOUT_MS = 5e3;
var METRICS_POLL_MS2 = 5e3;
function waitForIceGathering(pc, timeoutMs) {
  if (pc.iceGatheringState === "complete") {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      pc.onicegatheringstatechange = null;
      resolve();
    }, timeoutMs);
    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === "complete") {
        clearTimeout(timer);
        pc.onicegatheringstatechange = null;
        resolve();
      }
    };
  });
}
async function createWebRTCDriver(opts) {
  let readOnly = opts.readOnly;
  let disposed = false;
  let sequence = 0;
  let pc = null;
  let dc = null;
  let metricsTimer = null;
  const abortController = new AbortController();
  const cleanupListeners = [];
  opts.callbacks.onState("connecting");
  const pcFactory = opts.factories?.createPeerConnection ?? ((cfg) => {
    const Ctor = globalThis.RTCPeerConnection;
    if (!Ctor) {
      throw new Error("RTCPeerConnection is not available in this runtime");
    }
    return new Ctor(cfg);
  });
  const fetchFn = opts.factories?.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  const sendControl = (action) => {
    if (disposed || readOnly || !dc || dc.readyState !== "open") {
      return;
    }
    sequence += 1;
    try {
      dc.send(JSON.stringify({ type: "input", sequence, action }));
    } catch {
    }
  };
  try {
    pc = pcFactory({});
    pc.addTransceiver("video", { direction: "recvonly" });
    if (!readOnly) {
      const label = opts.protocol === PROTOCOL_DESKTOP ? DESKTOP_CONTROL_CHANNEL : BROWSER_CONTROL_CHANNEL;
      dc = pc.createDataChannel(label, { ordered: true });
    }
    pc.ontrack = (event) => {
      if (disposed) {
        return;
      }
      let stream = event.streams?.[0];
      if (!stream && event.track) {
        const MediaStreamCtor = globalThis.MediaStream;
        if (MediaStreamCtor) {
          stream = new MediaStreamCtor([event.track]);
        }
      }
      if (stream) {
        opts.videoElement.srcObject = stream;
        opts.videoElement.autoplay = true;
        opts.videoElement.playsInline = true;
        opts.videoElement.muted = true;
        try {
          const p = opts.videoElement.play?.();
          if (p && typeof p.catch === "function") {
            p.catch(() => {
            });
          }
        } catch {
        }
      }
    };
    pc.onconnectionstatechange = () => {
      if (disposed || !pc) {
        return;
      }
      const st = pc.connectionState;
      if (st === "connected") {
        opts.callbacks.onState("connected");
      } else if (st === "failed" || st === "closed" || st === "disconnected") {
        opts.callbacks.onState("disconnected", `webrtc ${st}`, "network");
      }
    };
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await waitForIceGathering(pc, ICE_GATHER_TIMEOUT_MS);
    const localDesc = pc.localDescription ?? offer;
    const payload = opts.protocol === PROTOCOL_DESKTOP ? {
      offer: { type: localDesc.type, sdp: localDesc.sdp },
      media: { video_codec: "video/VP8", width: 1280, height: 720, max_fps: 30, max_video_bitrate_kbps: 1800 },
      control_data_channel: !readOnly
    } : {
      offer: { type: localDesc.type, sdp: localDesc.sdp },
      video: { codec: "video/VP8", width: 1280, height: 720, max_fps: 30, max_bitrate_kbps: 1800 },
      control_data_channel: !readOnly
    };
    const resp = await fetchFn(opts.gatewayURI, {
      method: "POST",
      headers: {
        Authorization: `Ticket ${opts.ticket}`,
        "Content-Type": "application/json",
        Accept: "application/json"
      },
      body: JSON.stringify(payload),
      redirect: "error",
      signal: abortController.signal
    });
    const rawText = await resp.text();
    if (!resp.ok) {
      if (resp.status === 401 || resp.status === 403) {
        const reason = `HTTP ${resp.status}: access denied or session revoked`;
        opts.callbacks.onState("revoked", reason, "revoked");
        opts.callbacks.onRevoked(reason);
      } else {
        opts.callbacks.onState("failed", `HTTP ${resp.status}`, "unavailable");
      }
      throw new Error(sanitizeReason(rawText, `HTTP ${resp.status}`));
    }
    const answerDoc = JSON.parse(rawText);
    if (!answerDoc?.answer?.type || typeof answerDoc.answer.sdp !== "string") {
      throw new Error("Invalid WebRTC signaling answer");
    }
    await pc.setRemoteDescription({ type: answerDoc.answer.type, sdp: answerDoc.answer.sdp });
    opts.callbacks.onState("connected");
    const emitMetrics = async () => {
      if (disposed || !pc) {
        return;
      }
      let rttMs = null;
      if (typeof pc.getStats === "function") {
        try {
          const stats = await pc.getStats();
          for (const [, report] of stats) {
            if (report.type === "candidate-pair" && report.state === "succeeded" && typeof report.currentRoundTripTime === "number") {
              rttMs = Math.round(report.currentRoundTripTime * 1e3);
              break;
            }
          }
        } catch {
        }
      }
      const dims = opts.protocol === PROTOCOL_DESKTOP ? answerDoc.media : answerDoc.video;
      const w = opts.videoElement.videoWidth || dims?.width || 0;
      const h = opts.videoElement.videoHeight || dims?.height || 0;
      opts.callbacks.onMetrics({
        protocol: opts.protocol,
        resolution: w > 0 && h > 0 ? { width: w, height: h } : null,
        rttMs
      });
    };
    void emitMetrics();
    metricsTimer = setInterval(() => {
      void emitMetrics();
    }, METRICS_POLL_MS2);
    if (typeof opts.videoElement.addEventListener === "function") {
      const mapCoords = (ev) => {
        const rect = opts.videoElement.getBoundingClientRect();
        if (!rect || rect.width <= 0 || rect.height <= 0) {
          return null;
        }
        const vw = opts.videoElement.videoWidth || Math.round(rect.width);
        const vh = opts.videoElement.videoHeight || Math.round(rect.height);
        return {
          x: Math.max(0, Math.min(vw, Math.round((ev.clientX - rect.left) / rect.width * vw))),
          y: Math.max(0, Math.min(vh, Math.round((ev.clientY - rect.top) / rect.height * vh)))
        };
      };
      const onPointerDown = (ev) => {
        const pt = mapCoords(ev);
        if (pt) {
          sendControl({ kind: "pointer", event: "down", x: pt.x, y: pt.y, button: ev.button, coordinate_space: "video" });
        }
      };
      const onPointerUp = (ev) => {
        const pt = mapCoords(ev);
        if (pt) {
          sendControl({ kind: "pointer", event: "up", x: pt.x, y: pt.y, button: ev.button, coordinate_space: "video" });
        }
      };
      const onWheel = (ev) => {
        if (readOnly) {
          return;
        }
        ev.preventDefault();
        const pt = mapCoords(ev);
        sendControl({
          kind: "wheel",
          event: "wheel",
          x: pt?.x,
          y: pt?.y,
          delta_x: Math.round(ev.deltaX),
          delta_y: Math.round(ev.deltaY),
          coordinate_space: "video"
        });
      };
      const onKeyDown = (ev) => {
        if (readOnly) {
          return;
        }
        ev.preventDefault();
        sendControl({ kind: "keyboard", event: "key_down", key: ev.key });
      };
      const onKeyUp = (ev) => {
        if (readOnly) {
          return;
        }
        ev.preventDefault();
        sendControl({ kind: "keyboard", event: "key_up", key: ev.key });
      };
      opts.videoElement.addEventListener("mousedown", onPointerDown);
      opts.videoElement.addEventListener("mouseup", onPointerUp);
      opts.videoElement.addEventListener("wheel", onWheel, { passive: false });
      opts.videoElement.addEventListener("keydown", onKeyDown);
      opts.videoElement.addEventListener("keyup", onKeyUp);
      cleanupListeners.push(() => {
        opts.videoElement.removeEventListener("mousedown", onPointerDown);
        opts.videoElement.removeEventListener("mouseup", onPointerUp);
        opts.videoElement.removeEventListener("wheel", onWheel);
        opts.videoElement.removeEventListener("keydown", onKeyDown);
        opts.videoElement.removeEventListener("keyup", onKeyUp);
      });
    }
  } catch (err) {
    if (pc) {
      try {
        pc.close();
      } catch {
      }
      pc = null;
    }
    throw err;
  }
  return {
    protocol: opts.protocol,
    setReadOnly(nextReadOnly) {
      readOnly = nextReadOnly;
    },
    setTheme(_theme) {
    },
    sendText(text) {
      if (disposed || readOnly || !text) {
        return;
      }
      sendControl({ kind: "text", event: "insert_text", text: text.slice(0, 1024) });
    },
    requestResync() {
      if (disposed || !dc || dc.readyState !== "open") {
        return;
      }
      sequence += 1;
      try {
        dc.send(JSON.stringify({ type: "stream.resync", sequence }));
      } catch {
      }
    },
    focusInput() {
      if (!disposed && !readOnly) {
        opts.videoElement.focus?.();
      }
    },
    disconnect() {
      if (disposed) {
        return;
      }
      disposed = true;
      abortController.abort();
      if (metricsTimer) {
        clearInterval(metricsTimer);
        metricsTimer = null;
      }
      for (const fn of cleanupListeners.splice(0)) {
        fn();
      }
      if (dc) {
        try {
          dc.close();
        } catch {
        }
        dc = null;
      }
      if (pc) {
        try {
          pc.close();
        } catch {
        }
        pc = null;
      }
      opts.videoElement.srcObject = null;
    }
  };
}

// src/element.ts
var VIEWER_BASE_CSS = `
:host {
  display: block;
  position: relative;
  width: 100%;
  height: 100%;
  min-width: 240px;
  min-height: 180px;
  overflow: hidden;
  box-sizing: border-box;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --sv-bg: #f4f4f5;
  --sv-fg: #18181b;
  --sv-muted: #52525b;
  --sv-pill-bg: rgba(255, 255, 255, 0.92);
  --sv-pill-border: rgba(24, 24, 27, 0.12);
  --sv-revoked-bg: rgba(254, 242, 242, 0.95);
  --sv-revoked-fg: #b91c1c;
  --sv-revoked-border: #fecaca;
  background: var(--sv-bg);
  color: var(--sv-fg);
}
:host([theme="dark"]) {
  --sv-bg: #09090b;
  --sv-fg: #fafafa;
  --sv-muted: #a1a1aa;
  --sv-pill-bg: rgba(24, 24, 27, 0.9);
  --sv-pill-border: rgba(255, 255, 255, 0.14);
  --sv-revoked-bg: rgba(69, 10, 10, 0.92);
  --sv-revoked-fg: #fecaca;
  --sv-revoked-border: rgba(248, 113, 113, 0.35);
}
@media (prefers-color-scheme: dark) {
  :host([theme="auto"]), :host(:not([theme])) {
    --sv-bg: #09090b;
    --sv-fg: #fafafa;
    --sv-muted: #a1a1aa;
    --sv-pill-bg: rgba(24, 24, 27, 0.9);
    --sv-pill-border: rgba(255, 255, 255, 0.14);
    --sv-revoked-bg: rgba(69, 10, 10, 0.92);
    --sv-revoked-fg: #fecaca;
    --sv-revoked-border: rgba(248, 113, 113, 0.35);
  }
}
.sv-root {
  position: relative;
  width: 100%;
  height: 100%;
  background: var(--sv-bg);
  overflow: hidden;
}
.sv-stage {
  width: 100%;
  height: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
}
.sv-stage.sv-terminal {
  display: block;
  padding: 6px;
  box-sizing: border-box;
}
.sv-video {
  width: 100%;
  height: 100%;
  object-fit: contain;
  outline: none;
  background: var(--sv-bg);
}
.sv-overlay {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  pointer-events: none;
  z-index: 10;
  transition: opacity 0.18s ease;
}
.sv-overlay[hidden] {
  display: none;
}
.sv-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 14px;
  border-radius: 999px;
  background: var(--sv-pill-bg);
  color: var(--sv-muted);
  border: 1px solid var(--sv-pill-border);
  font-size: 12px;
  font-weight: 500;
  backdrop-filter: blur(8px);
}
.sv-pill.sv-revoked {
  background: var(--sv-revoked-bg);
  color: var(--sv-revoked-fg);
  border-color: var(--sv-revoked-border);
}
.sv-badge {
  position: absolute;
  top: 10px;
  right: 10px;
  z-index: 15;
  padding: 3px 10px;
  border-radius: 999px;
  background: var(--sv-pill-bg);
  color: var(--sv-muted);
  border: 1px solid var(--sv-pill-border);
  font-size: 11px;
  font-weight: 600;
  pointer-events: none;
}
.sv-badge[hidden] {
  display: none;
}
`;
var BaseHTMLElement = typeof globalThis.HTMLElement !== "undefined" ? globalThis.HTMLElement : class {
};
var SandboxViewerElement = class extends BaseHTMLElement {
  static get observedAttributes() {
    return ["read-only", "theme", "require-tls", "clipboard-sync"];
  }
  _pendingGrant = null;
  _activeDriver = null;
  _protocol = null;
  _connectionId = "";
  _accessMode = "view";
  _state = "idle";
  _readOnly = false;
  _readOnlyExplicit = false;
  _theme = "auto";
  _requireTLS = false;
  _clipboardSync = false;
  _generation = 0;
  _isConnectedToDOM = false;
  _factories;
  _rootEl = null;
  _stageEl = null;
  _overlayEl = null;
  _pillEl = null;
  _badgeEl = null;
  constructor() {
    super();
    if (typeof this.attachShadow === "function" && typeof document !== "undefined") {
      const shadow = this.attachShadow({ mode: "open" });
      const styleEl = document.createElement("style");
      styleEl.textContent = VIEWER_BASE_CSS + "\n" + virtual_xterm_css_default;
      const rootEl = document.createElement("div");
      rootEl.className = "sv-root";
      const stageEl = document.createElement("div");
      stageEl.className = "sv-stage";
      const overlayEl = document.createElement("div");
      overlayEl.className = "sv-overlay";
      const pillEl = document.createElement("span");
      pillEl.className = "sv-pill";
      pillEl.textContent = "Idle";
      overlayEl.appendChild(pillEl);
      const badgeEl = document.createElement("span");
      badgeEl.className = "sv-badge";
      badgeEl.textContent = "View Only";
      badgeEl.hidden = true;
      rootEl.appendChild(stageEl);
      rootEl.appendChild(overlayEl);
      rootEl.appendChild(badgeEl);
      shadow.appendChild(styleEl);
      shadow.appendChild(rootEl);
      this._rootEl = rootEl;
      this._stageEl = stageEl;
      this._overlayEl = overlayEl;
      this._pillEl = pillEl;
      this._badgeEl = badgeEl;
    }
  }
  /** Optional transport factory overrides (primarily for testing or custom runtimes). */
  get transportFactories() {
    return this._factories;
  }
  set transportFactories(factories) {
    this._factories = factories;
  }
  get state() {
    return this._state;
  }
  get protocol() {
    return this._protocol;
  }
  /**
   * Standard ConnectionGrant setter. Stores the grant in private memory only
   * (never reflected to DOM attributes) and auto-connects when mounted.
   */
  get grant() {
    return this._pendingGrant;
  }
  set grant(value) {
    this._pendingGrant = value ? { ...value } : null;
    if (!value) {
      this.disconnect();
      return;
    }
    if (this._isConnectedToDOM) {
      void this.connect(value).catch(() => {
      });
    }
  }
  get readOnly() {
    return this._readOnly;
  }
  set readOnly(value) {
    const next = Boolean(value);
    this._readOnlyExplicit = true;
    this._readOnly = next;
    this._syncReadOnlyUI();
    this._activeDriver?.setReadOnly(next);
  }
  get theme() {
    return this._theme;
  }
  set theme(value) {
    const next = value === "light" || value === "dark" || value === "auto" ? value : "auto";
    this._theme = next;
    if (typeof this.setAttribute === "function" && this.getAttribute("theme") !== next) {
      this.setAttribute("theme", next);
    }
    this._activeDriver?.setTheme(next);
  }
  get requireTLS() {
    return this._requireTLS;
  }
  set requireTLS(value) {
    this._requireTLS = Boolean(value);
  }
  get clipboardSync() {
    return this._clipboardSync;
  }
  set clipboardSync(value) {
    this._clipboardSync = Boolean(value);
  }
  connectedCallback() {
    this._isConnectedToDOM = true;
    if (this._pendingGrant && !this._activeDriver) {
      const g = this._pendingGrant;
      void this.connect(g).catch(() => {
      });
    }
  }
  disconnectedCallback() {
    this._isConnectedToDOM = false;
    this.disconnect();
  }
  attributeChangedCallback(name, _oldVal, newVal) {
    switch (name) {
      case "read-only":
        this._readOnlyExplicit = true;
        this._readOnly = newVal !== null && newVal !== "false";
        this._syncReadOnlyUI();
        this._activeDriver?.setReadOnly(this._readOnly);
        break;
      case "theme":
        this._theme = newVal === "light" || newVal === "dark" || newVal === "auto" ? newVal : "auto";
        this._activeDriver?.setTheme(this._theme);
        break;
      case "require-tls":
        this._requireTLS = newVal !== null && newVal !== "false";
        break;
      case "clipboard-sync":
        this._clipboardSync = newVal !== null && newVal !== "false";
        break;
    }
  }
  /**
   * Connects the viewer using the provided ConnectionGrant (or previously
   * assigned `.grant`). Consumes and clears the single-use ticket immediately.
   */
  async connect(grant) {
    const source = grant ?? this._pendingGrant;
    if (!source) {
      throw new Error("ConnectionGrant is required");
    }
    const ticket = typeof source.connection_ticket === "string" ? source.connection_ticket.trim() : "";
    if (!ticket) {
      throw new Error("connection_ticket is required and single-use");
    }
    if (this._pendingGrant) {
      this._pendingGrant = { ...this._pendingGrant, connection_ticket: "" };
    }
    if (grant && typeof grant === "object") {
      this._pendingGrant = { ...grant, connection_ticket: "" };
    }
    const protocol = normalizeProtocol(source.protocol_profile);
    const transportKind = protocol === PROTOCOL_RFB || protocol === PROTOCOL_TERMINAL ? "ws" : "http";
    const gatewayURI = validateGatewayURI(source.gateway_uri, transportKind, this._requireTLS);
    this.disconnect();
    const gen = ++this._generation;
    this._protocol = protocol;
    this._connectionId = typeof source.connection_id === "string" ? source.connection_id : "";
    this._accessMode = source.access_mode === "control" ? "control" : "view";
    const effectiveReadOnly = this._readOnlyExplicit ? this._readOnly : this._accessMode !== "control";
    this._readOnly = effectiveReadOnly;
    this._syncReadOnlyUI();
    const stage = this._prepareStage(protocol);
    const callbacks = {
      onState: (state, detail, reason) => {
        if (gen !== this._generation) {
          return;
        }
        this._setState(state, detail, reason);
      },
      onRevoked: (reason) => {
        if (gen !== this._generation) {
          return;
        }
        this._emit("sandbox-revoked", {
          reason: sanitizeReason(reason, "session revoked"),
          protocol: this._protocol,
          connectionId: this._connectionId
        });
      },
      onMetrics: (metrics) => {
        if (gen !== this._generation) {
          return;
        }
        this._emit("sandbox-metrics", metrics);
      },
      onClipboard: (clipboard) => {
        if (gen !== this._generation) {
          return;
        }
        this._emit("sandbox-clipboard", clipboard);
      }
    };
    let driver;
    if (protocol === PROTOCOL_RFB) {
      driver = await createRFBDriver({
        container: stage,
        gatewayURI,
        ticket,
        readOnly: effectiveReadOnly,
        theme: this._theme,
        clipboardSync: this._clipboardSync,
        factories: this._factories,
        callbacks
      });
    } else if (protocol === PROTOCOL_TERMINAL) {
      driver = await createTerminalDriver({
        container: stage,
        gatewayURI,
        ticket,
        readOnly: effectiveReadOnly,
        theme: this._theme,
        factories: this._factories,
        callbacks
      });
    } else {
      const video = this._createVideoElement(stage);
      driver = await createWebRTCDriver({
        videoElement: video,
        protocol,
        gatewayURI,
        ticket,
        readOnly: effectiveReadOnly,
        factories: this._factories,
        callbacks
      });
    }
    if (gen !== this._generation) {
      driver.disconnect();
      return;
    }
    this._activeDriver = driver;
  }
  disconnect() {
    this._generation += 1;
    if (this._activeDriver) {
      const drv = this._activeDriver;
      this._activeDriver = null;
      drv.disconnect();
    }
    if (this._stageEl) {
      while (this._stageEl.firstChild) {
        this._stageEl.removeChild(this._stageEl.firstChild);
      }
    }
    if (this._state !== "idle" && this._state !== "revoked") {
      this._setState("disconnected", "disconnected", "normal");
    }
  }
  sendText(text) {
    if (!this._readOnly) {
      this._activeDriver?.sendText(text);
    }
  }
  requestResync() {
    this._activeDriver?.requestResync();
  }
  async enterFullscreen() {
    const target = this._rootEl ?? this;
    if (target && typeof target.requestFullscreen === "function") {
      await target.requestFullscreen();
    }
  }
  async exitFullscreen() {
    if (typeof document !== "undefined" && document.fullscreenElement && typeof document.exitFullscreen === "function") {
      await document.exitFullscreen();
    }
  }
  focusInput() {
    if (!this._readOnly) {
      this._activeDriver?.focusInput();
    }
  }
  _prepareStage(protocol) {
    if (this._stageEl) {
      while (this._stageEl.firstChild) {
        this._stageEl.removeChild(this._stageEl.firstChild);
      }
      this._stageEl.className = protocol === PROTOCOL_TERMINAL ? "sv-stage sv-terminal" : "sv-stage";
      return this._stageEl;
    }
    return { style: {}, clientWidth: 1280, clientHeight: 720 };
  }
  _createVideoElement(stage) {
    if (typeof document !== "undefined" && typeof document.createElement === "function") {
      const video = document.createElement("video");
      video.className = "sv-video";
      video.autoplay = true;
      video.playsInline = true;
      video.muted = true;
      video.tabIndex = 0;
      stage.appendChild(video);
      return video;
    }
    return {
      srcObject: null,
      videoWidth: 0,
      videoHeight: 0,
      autoplay: true,
      playsInline: true,
      muted: true,
      play: () => Promise.resolve()
    };
  }
  _syncReadOnlyUI() {
    if (this._badgeEl) {
      this._badgeEl.hidden = !this._readOnly || this._state !== "connected";
    }
  }
  _setState(next, detail, reason) {
    this._state = next;
    const safeDetail = detail ? sanitizeReason(detail, "") : void 0;
    if (this._overlayEl && this._pillEl) {
      if (next === "connected") {
        this._overlayEl.hidden = true;
      } else {
        this._overlayEl.hidden = false;
        this._pillEl.className = next === "revoked" ? "sv-pill sv-revoked" : "sv-pill";
        switch (next) {
          case "connecting":
            this._pillEl.textContent = "Connecting\u2026";
            break;
          case "revoked":
            this._pillEl.textContent = safeDetail ? `Revoked \xB7 ${safeDetail}` : "Session Revoked";
            break;
          case "failed":
            this._pillEl.textContent = safeDetail ? `Unavailable \xB7 ${safeDetail}` : "Stream Unavailable";
            break;
          case "disconnected":
            this._pillEl.textContent = "Disconnected";
            break;
          default:
            this._pillEl.textContent = "Idle";
        }
      }
    }
    this._syncReadOnlyUI();
    this._emit("sandbox-state", {
      state: next,
      protocol: this._protocol,
      accessMode: this._accessMode,
      readOnly: this._readOnly,
      detail: safeDetail,
      reason
    });
  }
  _emit(name, detail) {
    if (typeof this.dispatchEvent === "function" && typeof CustomEvent !== "undefined") {
      this.dispatchEvent(new CustomEvent(name, { detail, bubbles: true, composed: true }));
    }
  }
};
function defineSandboxViewer(tagName = "sandbox-viewer") {
  if (typeof globalThis.customElements !== "undefined" && !globalThis.customElements.get(tagName)) {
    globalThis.customElements.define(tagName, SandboxViewerElement);
  }
  return SandboxViewerElement;
}
if (typeof globalThis.customElements !== "undefined") {
  defineSandboxViewer("sandbox-viewer");
}
export {
  BROWSER_CONTROL_CHANNEL,
  DESKTOP_CONTROL_CHANNEL,
  PROTOCOL_BROWSER_LIVE,
  PROTOCOL_DESKTOP,
  PROTOCOL_RFB,
  PROTOCOL_TERMINAL,
  SandboxViewerElement,
  TICKET_SUBPROTOCOL_PREFIX,
  defineSandboxViewer,
  isLoopbackHost,
  normalizeProtocol,
  sanitizeReason,
  validateGatewayURI
};
