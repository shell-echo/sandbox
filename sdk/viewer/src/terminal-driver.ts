import { isRevocationCloseCode, sanitizeReason } from "./security.js";
import {
  PROTOCOL_TERMINAL,
  TICKET_SUBPROTOCOL_PREFIX,
  type ActiveDriver,
  type DriverCallbacks,
  type FitAddonLike,
  type TerminalLike,
  type ViewerTheme,
  type ViewerTransportFactories,
  type WebSocketLike,
} from "./types.js";

const WS_OPEN = 1;
const MIN_COLS = 20;
const MAX_COLS = 500;
const MIN_ROWS = 5;
const MAX_ROWS = 200;

export interface TerminalDriverOptions {
  container: HTMLElement;
  gatewayURI: string;
  ticket: string;
  readOnly: boolean;
  theme: ViewerTheme;
  factories?: ViewerTransportFactories;
  callbacks: DriverCallbacks;
}

function xtermThemeColors(theme: ViewerTheme): Record<string, string> {
  const isDark =
    theme === "dark" ||
    (theme === "auto" &&
      typeof globalThis.matchMedia === "function" &&
      globalThis.matchMedia("(prefers-color-scheme: dark)").matches);
  if (isDark) {
    return {
      background: "#09090b",
      foreground: "#fafafa",
      cursor: "#fafafa",
      selectionBackground: "#3f3f46",
    };
  }
  return {
    background: "#fafafa",
    foreground: "#18181b",
    cursor: "#18181b",
    selectionBackground: "#d4d4d8",
  };
}

export async function createTerminalDriver(opts: TerminalDriverOptions): Promise<ActiveDriver> {
  let readOnly = opts.readOnly;
  let disposed = false;
  let resizeObserver: ResizeObserver | null = null;
  let term: TerminalLike | null = null;
  let fitAddon: FitAddonLike | null = null;
  let dataDisposable: { dispose(): void } | null = null;
  let ws: WebSocketLike | null = null;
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
      import("@xterm/xterm"),
      import("@xterm/addon-fit"),
    ]);
    const TerminalCtor =
      xtermMod.Terminal ??
      (xtermMod as unknown as { default?: { Terminal?: typeof xtermMod.Terminal } }).default?.Terminal;
    const FitCtor =
      fitMod.FitAddon ??
      (fitMod as unknown as { default?: { FitAddon?: typeof fitMod.FitAddon } }).default?.FitAddon;
    if (!TerminalCtor || !FitCtor) {
      throw new Error("Failed to load bundled xterm.js runtime");
    }
    const inst = new TerminalCtor({
      cursorBlink: !readOnly,
      fontFamily: 'ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace',
      fontSize: 13,
      theme: xtermThemeColors(opts.theme),
    });
    const fit = new FitCtor();
    inst.loadAddon(fit);
    inst.open(opts.container);
    try {
      fit.fit();
    } catch {
      // ignore if container has zero layout size yet
    }
    term = inst;
    fitAddon = fit;
  }

  const sendResize = (): void => {
    if (disposed || readOnly || !ws || ws.readyState !== WS_OPEN || !term) {
      return;
    }
    const cols = Math.max(MIN_COLS, Math.min(MAX_COLS, Math.trunc(term.cols || 80)));
    const rows = Math.max(MIN_ROWS, Math.min(MAX_ROWS, Math.trunc(term.rows || 24)));
    try {
      ws.send(JSON.stringify({ type: "resize", cols, rows }));
    } catch {
      // ignore transient send errors
    }
  };

  dataDisposable = term.onData((data: string) => {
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
        // ignore layout errors
      }
      sendResize();
    });
    resizeObserver.observe(opts.container);
  }

  const wsFactory =
    opts.factories?.createWebSocket ??
    ((url: string, protocols: string[]): WebSocketLike => {
      const Ctor = (globalThis as unknown as { WebSocket?: new (u: string, p: string[]) => WebSocketLike }).WebSocket;
      if (!Ctor) {
        throw new Error("WebSocket is not available in this runtime");
      }
      return new Ctor(url, protocols);
    });

  ws = wsFactory(opts.gatewayURI, [
    PROTOCOL_TERMINAL,
    `${TICKET_SUBPROTOCOL_PREFIX}${opts.ticket}`,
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
      rttMs: Math.max(0, Date.now() - connectStartedAt),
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
    const code = event?.code ?? 1000;
    const reason = sanitizeReason(event?.reason, `ws close ${code}`);
    if (isRevocationCloseCode(code)) {
      opts.callbacks.onState("revoked", reason, "revoked");
      opts.callbacks.onRevoked(reason);
      return;
    }
    opts.callbacks.onState("disconnected", reason, code === 1000 ? "normal" : "network");
  };

  ws.onerror = () => {
    if (disposed) {
      return;
    }
    opts.callbacks.onState("failed", "terminal websocket error", "network");
  };

  return {
    protocol: PROTOCOL_TERMINAL,
    setReadOnly(nextReadOnly: boolean) {
      readOnly = nextReadOnly;
      if (!nextReadOnly) {
        sendResize();
      }
    },
    setTheme(_theme: ViewerTheme) {
      // xterm theme updates cleanly on CSS host background; no reconnect required.
    },
    sendText(text: string) {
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
        // ignore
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
          ws.close(1000, "client disconnect");
        } catch {
          // ignore
        }
        ws = null;
      }
      if (term) {
        try {
          term.dispose();
        } catch {
          // ignore
        }
        term = null;
      }
      fitAddon = null;
    },
  };
}
