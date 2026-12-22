import xtermCss from "virtual:xterm-css";
import { createRFBDriver } from "./rfb-driver.js";
import { normalizeProtocol, sanitizeReason, validateGatewayURI } from "./security.js";
import { createTerminalDriver } from "./terminal-driver.js";
import {
  PROTOCOL_RFB,
  PROTOCOL_TERMINAL,
  type ActiveDriver,
  type ConnectionGrantLike,
  type SandboxClipboardDetail,
  type SandboxMetricsDetail,
  type SandboxRevokedDetail,
  type SandboxStateDetail,
  type ViewerAccessMode,
  type ViewerDisconnectReason,
  type ViewerProtocol,
  type ViewerState,
  type ViewerTheme,
  type ViewerTransportFactories,
} from "./types.js";
import { createWebRTCDriver } from "./webrtc-driver.js";

const VIEWER_BASE_CSS = `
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

// SSR-safe base class: allows importing this module safely in Node.js / SSR
// environments where HTMLElement is undefined.
const BaseHTMLElement: typeof HTMLElement =
  typeof globalThis.HTMLElement !== "undefined"
    ? globalThis.HTMLElement
    : (class {} as unknown as typeof HTMLElement);

export class SandboxViewerElement extends BaseHTMLElement {
  static get observedAttributes(): string[] {
    return ["read-only", "theme", "require-tls", "clipboard-sync"];
  }

  private _pendingGrant: ConnectionGrantLike | null = null;
  private _activeDriver: ActiveDriver | null = null;
  private _protocol: ViewerProtocol | null = null;
  private _connectionId = "";
  private _accessMode: ViewerAccessMode = "view";
  private _state: ViewerState = "idle";
  private _readOnly = false;
  private _readOnlyExplicit = false;
  private _theme: ViewerTheme = "auto";
  private _requireTLS = false;
  private _clipboardSync = false;
  private _generation = 0;
  private _isConnectedToDOM = false;
  private _factories?: ViewerTransportFactories;

  private _rootEl: HTMLDivElement | null = null;
  private _stageEl: HTMLDivElement | null = null;
  private _overlayEl: HTMLDivElement | null = null;
  private _pillEl: HTMLSpanElement | null = null;
  private _badgeEl: HTMLSpanElement | null = null;

  constructor() {
    super();
    if (typeof this.attachShadow === "function" && typeof document !== "undefined") {
      const shadow = this.attachShadow({ mode: "open" });

      const styleEl = document.createElement("style");
      styleEl.textContent = VIEWER_BASE_CSS + "\n" + xtermCss;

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
  get transportFactories(): ViewerTransportFactories | undefined {
    return this._factories;
  }

  set transportFactories(factories: ViewerTransportFactories | undefined) {
    this._factories = factories;
  }

  get state(): ViewerState {
    return this._state;
  }

  get protocol(): ViewerProtocol | null {
    return this._protocol;
  }

  /**
   * Standard ConnectionGrant setter. Stores the grant in private memory only
   * (never reflected to DOM attributes) and auto-connects when mounted.
   */
  get grant(): ConnectionGrantLike | null {
    return this._pendingGrant;
  }

  set grant(value: ConnectionGrantLike | null) {
    this._pendingGrant = value ? { ...value } : null;
    if (!value) {
      this.disconnect();
      return;
    }
    if (this._isConnectedToDOM) {
      void this.connect(value).catch(() => {});
    }
  }

  get readOnly(): boolean {
    return this._readOnly;
  }

  set readOnly(value: boolean) {
    const next = Boolean(value);
    this._readOnlyExplicit = true;
    this._readOnly = next;
    this._syncReadOnlyUI();
    this._activeDriver?.setReadOnly(next);
  }

  get theme(): ViewerTheme {
    return this._theme;
  }

  set theme(value: ViewerTheme) {
    const next: ViewerTheme = value === "light" || value === "dark" || value === "auto" ? value : "auto";
    this._theme = next;
    if (typeof this.setAttribute === "function" && this.getAttribute("theme") !== next) {
      this.setAttribute("theme", next);
    }
    this._activeDriver?.setTheme(next);
  }

  get requireTLS(): boolean {
    return this._requireTLS;
  }

  set requireTLS(value: boolean) {
    this._requireTLS = Boolean(value);
  }

  get clipboardSync(): boolean {
    return this._clipboardSync;
  }

  set clipboardSync(value: boolean) {
    this._clipboardSync = Boolean(value);
  }

  connectedCallback(): void {
    this._isConnectedToDOM = true;
    if (this._pendingGrant && !this._activeDriver) {
      const g = this._pendingGrant;
      void this.connect(g).catch(() => {});
    }
  }

  disconnectedCallback(): void {
    this._isConnectedToDOM = false;
    this.disconnect();
  }

  attributeChangedCallback(name: string, _oldVal: string | null, newVal: string | null): void {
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
  async connect(grant?: ConnectionGrantLike): Promise<void> {
    const source = grant ?? this._pendingGrant;
    if (!source) {
      throw new Error("ConnectionGrant is required");
    }

    const ticket = typeof source.connection_ticket === "string" ? source.connection_ticket.trim() : "";
    if (!ticket) {
      throw new Error("connection_ticket is required and single-use");
    }

    // Consume and wipe ticket from pending grant immediately before async work.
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
      onState: (state: ViewerState, detail?: string, reason?: ViewerDisconnectReason) => {
        if (gen !== this._generation) {
          return;
        }
        this._setState(state, detail, reason);
      },
      onRevoked: (reason: string) => {
        if (gen !== this._generation) {
          return;
        }
        this._emit<SandboxRevokedDetail>("sandbox-revoked", {
          reason: sanitizeReason(reason, "session revoked"),
          protocol: this._protocol,
          connectionId: this._connectionId,
        });
      },
      onMetrics: (metrics: SandboxMetricsDetail) => {
        if (gen !== this._generation) {
          return;
        }
        this._emit<SandboxMetricsDetail>("sandbox-metrics", metrics);
      },
      onClipboard: (clipboard: SandboxClipboardDetail) => {
        if (gen !== this._generation) {
          return;
        }
        this._emit<SandboxClipboardDetail>("sandbox-clipboard", clipboard);
      },
    };

    let driver: ActiveDriver;
    if (protocol === PROTOCOL_RFB) {
      driver = await createRFBDriver({
        container: stage,
        gatewayURI,
        ticket,
        readOnly: effectiveReadOnly,
        theme: this._theme,
        clipboardSync: this._clipboardSync,
        factories: this._factories,
        callbacks,
      });
    } else if (protocol === PROTOCOL_TERMINAL) {
      driver = await createTerminalDriver({
        container: stage,
        gatewayURI,
        ticket,
        readOnly: effectiveReadOnly,
        theme: this._theme,
        factories: this._factories,
        callbacks,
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
        callbacks,
      });
    }

    if (gen !== this._generation) {
      driver.disconnect();
      return;
    }
    this._activeDriver = driver;
  }

  disconnect(): void {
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

  sendText(text: string): void {
    if (!this._readOnly) {
      this._activeDriver?.sendText(text);
    }
  }

  requestResync(): void {
    this._activeDriver?.requestResync();
  }

  async enterFullscreen(): Promise<void> {
    const target = this._rootEl ?? (this as unknown as HTMLElement);
    if (target && typeof target.requestFullscreen === "function") {
      await target.requestFullscreen();
    }
  }

  async exitFullscreen(): Promise<void> {
    if (typeof document !== "undefined" && document.fullscreenElement && typeof document.exitFullscreen === "function") {
      await document.exitFullscreen();
    }
  }

  focusInput(): void {
    if (!this._readOnly) {
      this._activeDriver?.focusInput();
    }
  }

  private _prepareStage(protocol: ViewerProtocol): HTMLElement {
    if (this._stageEl) {
      while (this._stageEl.firstChild) {
        this._stageEl.removeChild(this._stageEl.firstChild);
      }
      this._stageEl.className = protocol === PROTOCOL_TERMINAL ? "sv-stage sv-terminal" : "sv-stage";
      return this._stageEl;
    }
    return { style: {}, clientWidth: 1280, clientHeight: 720 } as unknown as HTMLElement;
  }

  private _createVideoElement(stage: HTMLElement): HTMLVideoElement {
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
      play: () => Promise.resolve(),
    } as unknown as HTMLVideoElement;
  }

  private _syncReadOnlyUI(): void {
    if (this._badgeEl) {
      this._badgeEl.hidden = !this._readOnly || this._state !== "connected";
    }
  }

  private _setState(next: ViewerState, detail?: string, reason?: ViewerDisconnectReason): void {
    this._state = next;
    const safeDetail = detail ? sanitizeReason(detail, "") : undefined;
    if (this._overlayEl && this._pillEl) {
      if (next === "connected") {
        this._overlayEl.hidden = true;
      } else {
        this._overlayEl.hidden = false;
        this._pillEl.className = next === "revoked" ? "sv-pill sv-revoked" : "sv-pill";
        switch (next) {
          case "connecting":
            this._pillEl.textContent = "Connecting…";
            break;
          case "revoked":
            this._pillEl.textContent = safeDetail ? `Revoked · ${safeDetail}` : "Session Revoked";
            break;
          case "failed":
            this._pillEl.textContent = safeDetail ? `Unavailable · ${safeDetail}` : "Stream Unavailable";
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
    this._emit<SandboxStateDetail>("sandbox-state", {
      state: next,
      protocol: this._protocol,
      accessMode: this._accessMode,
      readOnly: this._readOnly,
      detail: safeDetail,
      reason,
    });
  }

  private _emit<T>(name: string, detail: T): void {
    if (typeof this.dispatchEvent === "function" && typeof CustomEvent !== "undefined") {
      this.dispatchEvent(new CustomEvent<T>(name, { detail, bubbles: true, composed: true }));
    }
  }
}

/**
 * Registers `<sandbox-viewer>` in the browser CustomElementRegistry.
 * Safe no-op in Node.js / SSR environments where `customElements` is absent.
 */
export function defineSandboxViewer(tagName = "sandbox-viewer"): typeof SandboxViewerElement {
  if (typeof globalThis.customElements !== "undefined" && !globalThis.customElements.get(tagName)) {
    globalThis.customElements.define(tagName, SandboxViewerElement);
  }
  return SandboxViewerElement;
}

// Auto-register when loaded in a browser environment (SSR-safe no-op in Node).
if (typeof globalThis.customElements !== "undefined") {
  defineSandboxViewer("sandbox-viewer");
}
