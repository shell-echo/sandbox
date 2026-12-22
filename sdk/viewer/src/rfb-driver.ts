import type { NoVNCRFBInstance } from "@novnc/novnc";
import { isRevocationCloseCode, sanitizeReason } from "./security.js";
import {
  PROTOCOL_RFB,
  TICKET_SUBPROTOCOL_PREFIX,
  type ActiveDriver,
  type DriverCallbacks,
  type ViewerTheme,
  type ViewerTransportFactories,
} from "./types.js";

const MAX_SEND_TEXT_CHARS = 4096;
const METRICS_POLL_MS = 5000;

export interface RFBDriverOptions {
  container: HTMLElement;
  gatewayURI: string;
  ticket: string;
  readOnly: boolean;
  theme: ViewerTheme;
  clipboardSync: boolean;
  factories?: ViewerTransportFactories;
  callbacks: DriverCallbacks;
}

function backgroundForTheme(theme: ViewerTheme): string {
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

function keysymForCodePoint(cp: number): number | null {
  if (cp === 0x0a || cp === 0x0d) {
    return 0xff0d; // Return
  }
  if (cp === 0x09) {
    return 0xff09; // Tab
  }
  if (cp === 0x08) {
    return 0xff08; // BackSpace
  }
  if (cp >= 0x20 && cp <= 0x7e) {
    return cp;
  }
  if (cp >= 0x00a0 && cp <= 0x10ffff) {
    return 0x01000000 | cp;
  }
  return null;
}

export async function createRFBDriver(opts: RFBDriverOptions): Promise<ActiveDriver> {
  let readOnly = opts.readOnly;
  let clipboardSync = opts.clipboardSync;
  let disposed = false;
  let lastCloseCode: number | undefined;
  let lastCloseReason = "";
  let resizeObserver: ResizeObserver | null = null;
  let metricsTimer: ReturnType<typeof setInterval> | null = null;
  let reapplyNativeCursor: (() => void) | null = null;
  let connectStartedAt = Date.now();
  let initialRttMs: number | null = null;

  opts.callbacks.onState("connecting");

  const rfbOptions = {
    wsProtocols: [PROTOCOL_RFB, `${TICKET_SUBPROTOCOL_PREFIX}${opts.ticket}`],
    shared: true,
  };

  let rfb: NoVNCRFBInstance;
  try {
    if (opts.factories?.createRFB) {
      rfb = await opts.factories.createRFB(opts.container, opts.gatewayURI, rfbOptions);
    } else {
      const mod = await import("@novnc/novnc");
      const RFB = mod.default;
      rfb = new RFB(opts.container, opts.gatewayURI, rfbOptions);
    }
  } catch (err) {
    const msg = sanitizeReason(err instanceof Error ? err.message : String(err), "failed to initialize RFB client");
    opts.callbacks.onState("failed", msg, "unavailable");
    throw err;
  }

  // Observe underlying WebSocket close frame code (e.g. 1008 revocation) while
  // letting noVNC own the socket lifecycle cleanly.
  const rawWS = rfb._sock?._websocket;
  if (rawWS && typeof rawWS.addEventListener === "function") {
    rawWS.addEventListener("close", (ev: CloseEvent) => {
      lastCloseCode = ev.code;
      lastCloseReason = sanitizeReason(ev.reason, "");
    });
  }

  // Install hardware-scaled native CSS cursor (<= 32x32px) so only one crisp
  // cursor exists on screen without dual-cursor overlap.
  if (rfb._cursor && typeof document !== "undefined" && typeof document.createElement === "function") {
    const srcCanvas = document.createElement("canvas");
    const dstCanvas = document.createElement("canvas");
    let lastCursor: { rgba: Uint8ClampedArray; hotx: number; hoty: number; w: number; h: number } | null = null;

    const setCursorCSS = (cssValue: string): void => {
      if (rfb._canvas) {
        rfb._canvas.style.cursor = cssValue;
      }
      opts.container.style.cursor = cssValue;
    };

    const buildFallbackArrowCSS = (scale: number): string => {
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
      const hx = Math.max(1, Math.round((3 * sz) / 22));
      const hy = Math.max(1, Math.round((2 * sz) / 22));
      return `url("${dstCanvas.toDataURL("image/png")}") ${hx} ${hy}, default`;
    };

    const applyNativeScaledCursor = (
      rgba: Uint8ClampedArray | null,
      hotx: number,
      hoty: number,
      w: number,
      h: number
    ): void => {
      if (readOnly) {
        setCursorCSS("default");
        return;
      }
      const rawScale = Number(rfb._display?.scale) || 1;
      const scale = Math.max(0.5, Math.min(1.0, rawScale));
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
      const shotx = Math.min(sw - 1, Math.max(0, Math.round((hotx * sw) / w)));
      const shoty = Math.min(sh - 1, Math.max(0, Math.round((hoty * sh) / h)));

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

    rfb._cursor.attach = () => {};
    rfb._cursor.detach = () => {};
    rfb._cursor.move = () => {};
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
        const nextScale = Math.max(0.5, Math.min(1.0, Number(rfb._display?.scale) || 1));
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

  const emitMetrics = (): void => {
    if (disposed) {
      return;
    }
    const w = Number(rfb._fbWidth || rfb._canvas?.width || 0);
    const h = Number(rfb._fbHeight || rfb._canvas?.height || 0);
    opts.callbacks.onMetrics({
      protocol: PROTOCOL_RFB,
      resolution: w > 0 && h > 0 ? { width: w, height: h } : null,
      rttMs: initialRttMs,
    });
  };

  const onConnect = (): void => {
    if (disposed) {
      return;
    }
    initialRttMs = Math.max(0, Date.now() - connectStartedAt);
    opts.callbacks.onState("connected");
    emitMetrics();
    metricsTimer = setInterval(emitMetrics, METRICS_POLL_MS);
  };

  const onDisconnect = (evt: CustomEvent<Record<string, unknown>>): void => {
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

  const onSecurityFailure = (evt: CustomEvent<Record<string, unknown>>): void => {
    if (disposed) {
      return;
    }
    const reason = sanitizeReason(evt.detail?.reason, "RFB security handshake failed");
    opts.callbacks.onState("revoked", reason, "revoked");
    opts.callbacks.onRevoked(reason);
  };

  const onClipboard = (evt: CustomEvent<Record<string, unknown>>): void => {
    if (disposed || readOnly) {
      return;
    }
    const text = typeof evt.detail?.text === "string" ? evt.detail.text : "";
    if (!text) {
      return;
    }
    opts.callbacks.onClipboard({ text, direction: "remote" });
    if (clipboardSync && typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
  };

  rfb.addEventListener("connect", onConnect);
  rfb.addEventListener("disconnect", onDisconnect);
  rfb.addEventListener("securityfailure", onSecurityFailure);
  rfb.addEventListener("clipboard", onClipboard);

  return {
    protocol: PROTOCOL_RFB,
    setReadOnly(nextReadOnly: boolean) {
      readOnly = nextReadOnly;
      rfb.viewOnly = nextReadOnly;
      if (nextReadOnly) {
        try {
          rfb.clipboardPasteFrom("");
        } catch {
          // ignore if not connected yet
        }
      }
      reapplyNativeCursor?.();
    },
    setTheme(theme: ViewerTheme) {
      rfb.background = backgroundForTheme(theme);
    },
    sendText(text: string) {
      if (disposed || readOnly || !text) {
        return;
      }
      const bounded = text.length > MAX_SEND_TEXT_CHARS ? text.slice(0, MAX_SEND_TEXT_CHARS) : text;
      for (const ch of bounded) {
        const cp = ch.codePointAt(0);
        if (cp === undefined) {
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
        // ignore
      }
    },
  };
}
