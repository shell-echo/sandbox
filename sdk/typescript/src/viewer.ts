import { SandboxError } from "./client.js";

export type ViewerMode = "desktop" | "browser" | "terminal";
export type ViewerAccessMode = "view" | "control";
export type ViewerState =
  | "idle"
  | "connecting"
  | "connected"
  | "disconnected"
  | "revoked"
  | "failed";
export type ViewerDisconnectReason =
  | "normal"
  | "revoked"
  | "expired"
  | "network"
  | "unavailable";

export const PROTOCOL_RFB = "product-rfb.v1";
export const PROTOCOL_DESKTOP = "product-desktop.v1";
export const PROTOCOL_BROWSER_LIVE = "product-browser-live.v1";
export const PROTOCOL_TERMINAL = "product-terminal.v1";
export const TERMINAL_TICKET_SUBPROTOCOL_PREFIX = "product-ticket.";
export const RFB_TICKET_SUBPROTOCOL_PREFIX = "product-ticket.";
export const DESKTOP_CONTROL_CHANNEL = "product-desktop-control.v1";
export const BROWSER_CONTROL_CHANNEL = "product-browser-control.v1";

/** Wire shape returned by Product API POST /api/v1/workspaces/{id}/sessions/{sid}/connections. */
export interface ConnectionGrantLike {
  connection_id?: string;
  session_id?: string;
  protocol_profile: string;
  access_mode?: string;
  gateway_uri: string;
  connection_ticket: string;
  expires_at?: string;
}

export interface DesktopMediaOptions {
  videoCodec?: "video/VP8";
  width?: number;
  height?: number;
  maxFPS?: number;
  maxVideoBitrateKbps?: number;
  audioCodec?: "audio/opus";
  maxAudioBitrateKbps?: number;
}

export interface BrowserVideoOptions {
  codec?: "video/VP8";
  width?: number;
  height?: number;
  maxFPS?: number;
  maxBitrateKbps?: number;
}

export interface VideoElementLike {
  srcObject: unknown;
  src?: string;
  autoplay?: boolean;
  playsInline?: boolean;
  muted?: boolean;
  controls?: boolean;
  play?: () => Promise<void> | void;
}

export interface TerminalElementLike {
  textContent: string | null;
  scrollTop?: number;
  readonly scrollHeight?: number;
}

export interface PeerConnectionLike {
  connectionState: string;
  iceGatheringState: string;
  localDescription: { type: string; sdp: string } | null;
  ontrack: ((event: { streams?: unknown[]; track?: unknown }) => void) | null;
  onconnectionstatechange: (() => void) | null;
  onicegatheringstatechange: (() => void) | null;
  addTransceiver(kind: string, init?: { direction?: string }): unknown;
  createDataChannel(label: string, init?: { ordered?: boolean }): DataChannelLike;
  createOffer(): Promise<{ type: string; sdp: string }>;
  setLocalDescription(desc: { type: string; sdp: string }): Promise<void>;
  setRemoteDescription(desc: { type: string; sdp: string }): Promise<void>;
  close(): void;
}

export interface DataChannelLike {
  readonly readyState: string;
  onmessage: ((event: { data: string }) => void) | null;
  onclose: (() => void) | null;
  send(data: string): void;
  close(): void;
}

export interface WebSocketLike {
  readonly readyState: number;
  binaryType: string;
  onopen: (() => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onclose: ((event: { code?: number; reason?: string }) => void) | null;
  onerror: (() => void) | null;
  send(data: string | Uint8Array): void;
  close(code?: number, reason?: string): void;
}

export interface SandboxViewerOptions {
  /** Gateway URL returned by Product ConnectionGrant.gateway_uri. */
  gatewayURI: string;
  /** Short-lived, single-use ticket from Product ConnectionGrant.connection_ticket. */
  connectionTicket: string;
  /** Stream profile: "desktop", "browser", or "terminal" (auto-detected via SandboxViewer.fromGrant). */
  mode?: ViewerMode;
  /** "view" (default, read-only observation) or "control" (human takeover with DataChannel). */
  accessMode?: ViewerAccessMode;
  /** Target <video> element to attach the live VP8 MediaStream to (Desktop / Browser modes). */
  videoElement?: VideoElementLike;
  /** Optional plain DOM element (<pre>/<div>) for zero-config Coding terminal output. */
  terminalElement?: TerminalElementLike;
  /** Maximum characters retained in terminalElement ring buffer (default: 262144, min: 1024). */
  maxTerminalBufferChars?: number;
  /** Require wss:/https: even for loopback hosts (default: false; non-loopback always requires TLS). */
  requireTLS?: boolean;
  /** Callback invoked on incoming Coding/Terminal PTY chunks (ideal for xterm.js). */
  onTerminalData?: (text: string, rawBytes: Uint8Array) => void;
  /** Optional ICE/TURN servers for NAT traversal (match Gateway relay policy). */
  iceServers?: Array<{ urls: string | string[]; username?: string; credential?: string }>;
  /** Optional media negotiation caps for DesktopLive (defaults: 1280x720, 30fps, 1800kbps). */
  desktopMedia?: DesktopMediaOptions;
  /** Optional video negotiation caps for BrowserLive (defaults: 1280x720, 30fps, 1800kbps). */
  browserVideo?: BrowserVideoOptions;
  /** Required only when the session's recording_policy is "required". */
  recordingConsentReference?: string;
  /** Max time to wait for ICE gathering before posting SDP Offer (default: 5000ms). */
  iceGatheringTimeoutMs?: number;
  /** Called whenever viewer connection state transitions. */
  onStateChange?: (state: ViewerState, detail?: string, reason?: ViewerDisconnectReason) => void;
  /**
   * Called when Gateway explicitly rejects signaling (HTTP 401/403) or closes a
   * Terminal WebSocket with a policy-violation revocation code (1008/4401/4403).
   * Note: mid-session WebRTC peer teardown surfaces as `disconnected` with
   * reason `"network"` because ICE/DTLS teardown alone cannot distinguish
   * network loss from server-side revocation; request a fresh ConnectionGrant
   * to reconnect or verify authority.
   */
  onRevoked?: (reason: string) => void;
  /** Called when a control acknowledgement arrives on the DataChannel. */
  onControlAck?: (ack: { type: string; sequence: number; ok: boolean; text?: string }) => void;
  /** Injectable fetch implementation (defaults to global fetch). */
  fetchImpl?: typeof fetch;
  /** Injectable RTCPeerConnection factory for tests or custom WebRTC runtimes. */
  peerConnectionFactory?: (config: { iceServers?: unknown[] }) => PeerConnectionLike;
  /** Injectable WebSocket factory for tests or custom runtimes (Coding/Terminal mode). */
  webSocketFactory?: (url: string, protocols: string[]) => WebSocketLike;
}

export type FromGrantViewerOptions = Omit<
  SandboxViewerOptions,
  "gatewayURI" | "connectionTicket" | "mode" | "accessMode"
> & {
  accessMode?: ViewerAccessMode;
};

export type ViewerCoordinateSpace = "video" | "source";

export interface ViewerPointerAction {
  kind: "pointer";
  event: "move" | "down" | "up" | "click" | "double_click";
  x: number;
  y: number;
  /** 0 = left (default), 1 = middle, 2 = right. */
  button?: number;
  coordinate_space?: ViewerCoordinateSpace;
}

export interface ViewerWheelAction {
  kind: "wheel";
  event?: "wheel";
  /** Optional pointer position before scrolling (same coordinate space as pointer). */
  x?: number;
  y?: number;
  delta_x?: number;
  delta_y?: number;
  coordinate_space?: ViewerCoordinateSpace;
}

export interface ViewerKeyboardAction {
  kind: "keyboard";
  event?: "key_down" | "key_up" | "press" | "down" | "up";
  /** Standard Web DOM KeyboardEvent.key (e.g. "Enter", "Backspace", "ArrowUp", "Control+c") or X11 keysym. */
  key: string;
  modifiers?: Array<"Control" | "Shift" | "Alt" | "Meta" | string>;
}

export interface ViewerTextAction {
  kind: "text";
  event?: "insert_text" | "type";
  /** Valid UTF-8 text (1..1024 bytes, supports CJK / Unicode). */
  text: string;
}

export type ViewerControlAction =
  | ViewerPointerAction
  | ViewerWheelAction
  | ViewerKeyboardAction
  | ViewerTextAction;

export interface SandboxViewerSession {
  mode: ViewerMode;
  connectionId: string;
  accessMode: string;
  recordingMode: string;
  /** Negotiated WebRTC video dimensions (equals video.videoWidth x video.videoHeight). */
  videoWidth?: number;
  videoHeight?: number;
  /** True container screen / browser CSS viewport dimensions (e.g. 1920x1080). */
  sourceWidth?: number;
  sourceHeight?: number;
  /** Default coordinate space expected by the server ("video" = auto-scaled to source). */
  coordinateSpace?: ViewerCoordinateSpace;
}

const WS_OPEN = 1;
const DEFAULT_MAX_TERMINAL_BUFFER_CHARS = 256 * 1024;
const MIN_TERMINAL_BUFFER_CHARS = 1024;
const MIN_TERMINAL_COLS = 20;
const MAX_TERMINAL_COLS = 500;
const MIN_TERMINAL_ROWS = 5;
const MAX_TERMINAL_ROWS = 200;

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (normalized === "localhost" || normalized === "::1" || normalized === "0:0:0:0:0:0:0:1") {
    return true;
  }
  const parts = normalized.split(".");
  if (parts.length !== 4) {
    return false;
  }
  const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  return octets[0] === 127 && octets.every((n) => n >= 0 && n <= 255);
}

/**
 * Zero-dependency unified live viewer for sandbox.
 *
 * Call `SandboxViewer.fromGrant(grant, options)` so your UI never needs to
 * branch on Desktop vs. Browser vs. Coding:
 *   - `product-desktop.v1`      -> WebRTC VP8 video (browser-native decoding)
 *   - `product-browser-live.v1` -> WebRTC VP8 video (browser-native decoding)
 *   - `product-terminal.v1`     -> Lightweight PTY WebSocket text stream (zero video load)
 */
export class SandboxViewer {
  private readonly gatewayURI: string;
  private ticket: string | null;
  readonly mode: ViewerMode;
  private accessMode: ViewerAccessMode;
  private readonly videoElement?: VideoElementLike;
  private readonly terminalElement?: TerminalElementLike;
  private readonly maxTerminalBufferChars: number;
  private readonly onTerminalData?: (text: string, rawBytes: Uint8Array) => void;
  private readonly iceServers?: Array<{ urls: string | string[]; username?: string; credential?: string }>;
  private readonly desktopMedia: DesktopMediaOptions;
  private readonly browserVideo: BrowserVideoOptions;
  private readonly recordingConsentReference?: string;
  private readonly iceGatheringTimeoutMs: number;
  private readonly onStateChange?: (
    state: ViewerState,
    detail?: string,
    reason?: ViewerDisconnectReason
  ) => void;
  private readonly onRevoked?: (reason: string) => void;
  private readonly onControlAck?: (ack: { type: string; sequence: number; ok: boolean; text?: string }) => void;
  private readonly fetchFn: typeof fetch;
  private readonly pcFactory: (config: { iceServers?: unknown[] }) => PeerConnectionLike;
  private readonly wsFactory: (url: string, protocols: string[]) => WebSocketLike;
  private readonly grantConnectionId: string;

  private pc: PeerConnectionLike | null = null;
  private controlChannel: DataChannelLike | null = null;
  private ws: WebSocketLike | null = null;
  private textDecoder: TextDecoder | null = null;
  private terminalBuffer = "";
  private signalingAbort: AbortController | null = null;
  private pendingTerminalReject: ((err: Error) => void) | null = null;
  private generation = 0;
  private state: ViewerState = "idle";
  private sequence = 0;

  /** Map a Product ConnectionGrant `protocol_profile` to a viewer transport mode. */
  static modeFromProfile(protocolProfile: string): ViewerMode {
    switch (protocolProfile.trim()) {
      case PROTOCOL_RFB:
        throw new Error(
          `protocol_profile ${PROTOCOL_RFB} requires the <sandbox-viewer> Web Component (@shell-echo/sandbox-viewer)`
        );
      case PROTOCOL_DESKTOP:
        return "desktop";
      case PROTOCOL_BROWSER_LIVE:
        return "browser";
      case PROTOCOL_TERMINAL:
        return "terminal";
      default:
        throw new Error(`Unsupported sandbox protocol_profile for live viewing: ${protocolProfile}`);
    }
  }

  /**
   * Create a unified viewer directly from a Product API `ConnectionGrant`.
   * Automatically selects WebRTC (Desktop/Browser) or PTY WebSocket (Coding)
   * based on `grant.protocol_profile`.
   */
  static fromGrant(grant: ConnectionGrantLike, options: FromGrantViewerOptions = {}): SandboxViewer {
    const mode = SandboxViewer.modeFromProfile(grant.protocol_profile);
    const derivedAccess: ViewerAccessMode =
      options.accessMode ?? (grant.access_mode === "control" ? "control" : "view");
    const viewer = new SandboxViewer({
      ...options,
      gatewayURI: grant.gateway_uri,
      connectionTicket: grant.connection_ticket,
      mode,
      accessMode: derivedAccess,
    });
    if (grant.connection_id) {
      (viewer as unknown as { grantConnectionId: string }).grantConnectionId = grant.connection_id;
    }
    return viewer;
  }

  constructor(options: SandboxViewerOptions) {
    this.mode = options.mode ?? "desktop";
    const uri = options.gatewayURI.trim();
    const parsed = new URL(uri);
    if (this.mode === "terminal") {
      if (parsed.protocol !== "wss:" && parsed.protocol !== "ws:") {
        throw new Error(`Invalid terminal gatewayURI (expected ws: or wss:): ${uri}`);
      }
      if (parsed.protocol === "ws:" && (options.requireTLS || !isLoopbackHost(parsed.hostname))) {
        throw new Error(
          `Refusing to send terminal connection ticket over cleartext ws: to host ${parsed.hostname} (use wss:)`
        );
      }
    } else if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error(`Invalid live gatewayURI (expected https: or http:): ${uri}`);
    } else if (parsed.protocol === "http:" && (options.requireTLS || !isLoopbackHost(parsed.hostname))) {
      throw new Error(
        `Refusing to send live connection ticket over cleartext http: to host ${parsed.hostname} (use https:)`
      );
    }
    const maxTermChars = options.maxTerminalBufferChars ?? DEFAULT_MAX_TERMINAL_BUFFER_CHARS;
    if (!Number.isSafeInteger(maxTermChars) || maxTermChars < MIN_TERMINAL_BUFFER_CHARS) {
      throw new Error(
        `maxTerminalBufferChars must be a safe integer >= ${MIN_TERMINAL_BUFFER_CHARS}`
      );
    }
    const ticket = options.connectionTicket.trim();
    if (!ticket) {
      throw new Error("connectionTicket is required");
    }

    this.gatewayURI = uri;
    this.ticket = ticket;
    this.accessMode = options.accessMode ?? "view";
    this.videoElement = options.videoElement;
    this.terminalElement = options.terminalElement;
    this.maxTerminalBufferChars = maxTermChars;
    this.onTerminalData = options.onTerminalData;
    this.iceServers = options.iceServers;
    this.desktopMedia = options.desktopMedia ?? {};
    this.browserVideo = options.browserVideo ?? {};
    this.recordingConsentReference = options.recordingConsentReference?.trim() || undefined;
    this.iceGatheringTimeoutMs = options.iceGatheringTimeoutMs ?? 5000;
    this.onStateChange = options.onStateChange;
    this.onRevoked = options.onRevoked;
    this.onControlAck = options.onControlAck;
    this.fetchFn = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
    this.grantConnectionId = "";
    this.pcFactory =
      options.peerConnectionFactory ??
      ((cfg) => {
        const Ctor = (globalThis as unknown as { RTCPeerConnection?: new (c: unknown) => PeerConnectionLike })
          .RTCPeerConnection;
        if (!Ctor) {
          throw new Error("RTCPeerConnection is not available in this runtime");
        }
        return new Ctor(cfg);
      });
    this.wsFactory =
      options.webSocketFactory ??
      ((url, protocols) => {
        const Ctor = (globalThis as unknown as { WebSocket?: new (u: string, p: string[]) => WebSocketLike })
          .WebSocket;
        if (!Ctor) {
          throw new Error("WebSocket is not available in this runtime");
        }
        return new Ctor(url, protocols);
      });
  }

  get currentState(): ViewerState {
    return this.state;
  }

  private setState(next: ViewerState, detail?: string, reason?: ViewerDisconnectReason): void {
    this.state = next;
    this.onStateChange?.(next, detail, reason);
  }

  /**
   * Establish the live stream against the Gateway:
   *   - Desktop / Browser -> WebRTC SDP Offer/Answer + VP8 `<video>` track
   *   - Coding / Terminal -> PTY WebSocket (`product-terminal.v1`)
   *
   * Each ConnectionGrant ticket is single-use and consumed synchronously before
   * async signaling starts; reconnecting requires requesting a fresh grant.
   */
  async connect(): Promise<SandboxViewerSession> {
    if (!this.ticket) {
      throw new Error("connectionTicket was already consumed; obtain a fresh ConnectionGrant");
    }
    const ticket = this.ticket;
    this.ticket = null;
    if (this.pc || this.ws || this.signalingAbort) {
      this.disconnect();
    }
    const gen = ++this.generation;
    if (this.mode === "terminal") {
      return this.connectTerminal(ticket, gen);
    }
    return this.connectWebRTC(ticket, gen);
  }

  private connectTerminal(ticket: string, gen: number): Promise<SandboxViewerSession> {
    this.setState("connecting");
    if (gen !== this.generation) {
      return Promise.reject(new SandboxError(499, "connection aborted by client"));
    }
    this.textDecoder = new TextDecoder("utf-8", { fatal: false });

    let ws: WebSocketLike;
    try {
      ws = this.wsFactory(this.gatewayURI, [
        PROTOCOL_TERMINAL,
        `${TERMINAL_TICKET_SUBPROTOCOL_PREFIX}${ticket}`,
      ]);
      ws.binaryType = "arraybuffer";
      this.ws = ws;
    } catch (err) {
      this.generation += 1;
      this.cleanupTransport();
      const msg = err instanceof Error ? err.message : String(err);
      this.setState("failed", msg, "unavailable");
      return Promise.reject(err);
    }

    if (gen !== this.generation) {
      try {
        ws.close(1000, "stale connection");
      } catch {
        // ignore
      }
      return Promise.reject(new SandboxError(499, "connection aborted by client"));
    }

    return new Promise<SandboxViewerSession>((resolve, reject) => {
      let settled = false;
      this.pendingTerminalReject = (err: Error) => {
        if (!settled) {
          settled = true;
          this.pendingTerminalReject = null;
          reject(err);
        }
      };

      ws.onopen = () => {
        if (gen !== this.generation) {
          try {
            ws.close(1000, "stale connection");
          } catch {
            // ignore
          }
          if (!settled) {
            settled = true;
            this.pendingTerminalReject = null;
            reject(new SandboxError(499, "connection aborted by client"));
          }
          return;
        }
        settled = true;
        this.pendingTerminalReject = null;
        this.setState("connected");
        // Re-check generation in case onStateChange("connected") synchronously called disconnect().
        if (gen !== this.generation) {
          reject(new SandboxError(499, "connection aborted by client"));
          return;
        }
        resolve({
          mode: "terminal",
          connectionId: this.grantConnectionId,
          accessMode: this.accessMode,
          recordingMode: "disabled",
        });
      };

      ws.onmessage = (event) => {
        if (gen !== this.generation) {
          return;
        }
        let rawBytes: Uint8Array;
        let text: string;
        if (event.data instanceof ArrayBuffer) {
          rawBytes = new Uint8Array(event.data);
          text = this.textDecoder!.decode(rawBytes, { stream: true });
        } else if (event.data instanceof Uint8Array) {
          rawBytes = event.data;
          text = this.textDecoder!.decode(rawBytes, { stream: true });
        } else {
          text = String(event.data ?? "");
          rawBytes = new TextEncoder().encode(text);
        }
        if (this.terminalElement) {
          this.terminalBuffer += text;
          if (this.terminalBuffer.length > this.maxTerminalBufferChars) {
            this.terminalBuffer = this.terminalBuffer.slice(-this.maxTerminalBufferChars);
          }
          this.terminalElement.textContent = this.terminalBuffer;
          if (typeof this.terminalElement.scrollHeight === "number") {
            this.terminalElement.scrollTop = this.terminalElement.scrollHeight;
          }
        }
        this.onTerminalData?.(text, rawBytes);
      };

      ws.onclose = (event) => {
        if (gen !== this.generation) {
          return;
        }
        this.generation += 1;
        const code = event?.code ?? 1000;
        const rawReason = typeof event?.reason === "string" ? event.reason.replace(/[\r\n\t]+/g, " ").trim().slice(0, 120) : "";
        const reasonText = rawReason || `ws close ${code}`;
        this.ws = null;
        this.pendingTerminalReject = null;
        const isRevoked = code === 1008 || code === 4401 || code === 4403;
        if (!settled) {
          settled = true;
          if (isRevoked) {
            this.setState("revoked", reasonText, "revoked");
            this.onRevoked?.(reasonText);
          } else {
            this.setState("failed", reasonText, "unavailable");
          }
          reject(new SandboxError(isRevoked ? 403 : 503, reasonText));
          return;
        }
        if (isRevoked) {
          this.setState("revoked", reasonText, "revoked");
          this.onRevoked?.(reasonText);
        } else if (this.state === "connected") {
          const closeReason: ViewerDisconnectReason = code === 1000 ? "normal" : "network";
          this.setState("disconnected", reasonText, closeReason);
        }
      };

      ws.onerror = () => {
        if (gen !== this.generation) {
          return;
        }
        if (!settled) {
          settled = true;
          this.generation += 1;
          this.pendingTerminalReject = null;
          this.cleanupTransport();
          this.setState("failed", "terminal websocket error", "network");
          reject(new SandboxError(503, "terminal websocket error"));
        }
      };
    });
  }

  private async connectWebRTC(ticket: string, gen: number): Promise<SandboxViewerSession> {
    this.setState("connecting");
    if (gen !== this.generation) {
      throw new SandboxError(499, "connection aborted by client");
    }

    let pc: PeerConnectionLike | null = null;
    const abortController = new AbortController();
    this.signalingAbort = abortController;

    try {
      pc = this.pcFactory(this.iceServers ? { iceServers: this.iceServers } : {});
      this.pc = pc;

      pc.addTransceiver("video", { direction: "recvonly" });
      const wantAudio = this.mode === "desktop" && Boolean(this.desktopMedia.audioCodec);
      if (wantAudio) {
        pc.addTransceiver("audio", { direction: "recvonly" });
      }

      const wantControl = this.accessMode === "control";
      if (wantControl) {
        const label = this.mode === "desktop" ? DESKTOP_CONTROL_CHANNEL : BROWSER_CONTROL_CHANNEL;
        const dc = pc.createDataChannel(label, { ordered: true });
        dc.onmessage = (event) => {
          if (gen !== this.generation) {
            return;
          }
          try {
            const ack = JSON.parse(event.data);
            if (ack && typeof ack.sequence === "number") {
              this.onControlAck?.(ack);
            }
          } catch {
            // Ignore malformed control frames.
          }
        };
        this.controlChannel = dc;
      }

      pc.ontrack = (event) => {
        if (gen !== this.generation || !this.videoElement) {
          return;
        }
        let stream = event.streams?.[0];
        if (!stream && event.track) {
          const MediaStreamCtor = (globalThis as unknown as { MediaStream?: new (tracks: unknown[]) => unknown })
            .MediaStream;
          if (MediaStreamCtor) {
            stream = new MediaStreamCtor([event.track]);
          }
        }
        if (stream) {
          this.videoElement.srcObject = stream;
          this.videoElement.autoplay = true;
          this.videoElement.playsInline = true;
          this.videoElement.muted = !wantAudio;
          Promise.resolve(this.videoElement.play?.()).catch(() => {});
        }
      };

      pc.onconnectionstatechange = () => {
        if (gen !== this.generation || !pc) {
          return;
        }
        const cs = pc.connectionState;
        if (cs === "connected") {
          this.setState("connected");
        } else if (cs === "failed") {
          // Advance generation, abort any pending signaling, and tear down transport
          // so delayed PeerConnection events can never resurrect a failed session.
          this.generation += 1;
          if (this.signalingAbort) {
            this.signalingAbort.abort();
            this.signalingAbort = null;
          }
          this.cleanupTransport();
          this.setState("failed", "webrtc peer failed", "network");
        } else if (cs === "closed" || cs === "disconnected") {
          if (this.state === "connected") {
            this.setState("disconnected", cs, "network");
          }
        }
      };

      const offer = await pc.createOffer();
      if (gen !== this.generation) {
        throw new SandboxError(499, "connection aborted by client");
      }
      await pc.setLocalDescription(offer);
      if (gen !== this.generation) {
        throw new SandboxError(499, "connection aborted by client");
      }
      await this.waitForICEGathering(pc, abortController.signal);
      if (gen !== this.generation) {
        throw new SandboxError(499, "connection aborted by client");
      }

      const localOffer = pc.localDescription ?? offer;
      const payload = this.buildSignalingPayload(localOffer, wantControl);

      const resp = await this.fetchFn(this.gatewayURI, {
        method: "POST",
        credentials: "omit",
        redirect: "error",
        signal: abortController.signal,
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          Authorization: `Ticket ${ticket}`,
        },
        body: JSON.stringify(payload),
      });
      if (gen !== this.generation) {
        throw new SandboxError(499, "connection aborted by client");
      }

      const text = await resp.text();
      if (gen !== this.generation) {
        throw new SandboxError(499, "connection aborted by client");
      }
      if (!resp.ok) {
        this.cleanupTransport();
        if (resp.status === 401 || resp.status === 403) {
          const reason = `HTTP ${resp.status}: access denied or session revoked`;
          this.setState("revoked", reason, "revoked");
          this.onRevoked?.(reason);
        } else {
          this.setState("failed", `HTTP ${resp.status}`, "unavailable");
        }
        const safeMsg = (text || resp.statusText || `HTTP ${resp.status}`)
          .replace(/[\r\n\t]+/g, " ")
          .trim()
          .slice(0, 160);
        throw new SandboxError(resp.status, safeMsg);
      }

      const answerDoc = JSON.parse(text) as {
        answer?: { type?: string; sdp?: string };
        connection_id?: string;
        access_mode?: string;
        recording_mode?: string;
        media?: { width?: number; height?: number };
        video?: { width?: number; height?: number };
        source_width?: number;
        source_height?: number;
        coordinate_space?: string;
      };
      if (!answerDoc || !answerDoc.answer || typeof answerDoc.answer.sdp !== "string" || !answerDoc.answer.type) {
        throw new SandboxError(502, "invalid signaling answer from gateway");
      }
      await pc.setRemoteDescription({ type: answerDoc.answer.type, sdp: answerDoc.answer.sdp });
      if (gen !== this.generation) {
        throw new SandboxError(499, "connection aborted by client");
      }
      if (this.signalingAbort === abortController) {
        this.signalingAbort = null;
      }

      if (answerDoc.access_mode === "view" || answerDoc.access_mode === "control") {
        this.accessMode = answerDoc.access_mode;
      }

      const negotiatedDims = this.mode === "browser" ? answerDoc.video : answerDoc.media;
      const session: SandboxViewerSession = {
        mode: this.mode,
        connectionId: answerDoc.connection_id ?? this.grantConnectionId,
        accessMode: this.accessMode,
        recordingMode: answerDoc.recording_mode ?? "disabled",
      };
      if (typeof negotiatedDims?.width === "number" && typeof negotiatedDims?.height === "number") {
        session.videoWidth = negotiatedDims.width;
        session.videoHeight = negotiatedDims.height;
      }
      if (typeof answerDoc.source_width === "number" && typeof answerDoc.source_height === "number") {
        session.sourceWidth = answerDoc.source_width;
        session.sourceHeight = answerDoc.source_height;
      }
      if (answerDoc.coordinate_space === "video" || answerDoc.coordinate_space === "source") {
        session.coordinateSpace = answerDoc.coordinate_space;
      }
      return session;
    } catch (err) {
      if (this.signalingAbort === abortController) {
        this.signalingAbort = null;
      }
      if (gen === this.generation) {
        // Advance generation so delayed PeerConnection callbacks (e.g. a late
        // "connected" event) can never resurrect a failed or revoked session.
        this.generation += 1;
        this.cleanupTransport();
        if (this.state !== "revoked" && this.state !== "disconnected" && this.state !== "failed") {
          const detail = err instanceof Error ? err.message : String(err);
          const reason: ViewerDisconnectReason =
            err instanceof SandboxError && err.status >= 500 ? "unavailable" : "network";
          this.setState("failed", detail, reason);
        }
      } else if (pc) {
        try {
          pc.close();
        } catch {
          // ignore
        }
      }
      throw err;
    }
  }

  /** Send keyboard/shell bytes to an active Coding/Terminal PTY WebSocket. */
  sendTerminalInput(data: string | Uint8Array): void {
    if (this.accessMode !== "control") {
      throw new Error("Terminal input is disabled in view mode (requires accessMode='control')");
    }
    if (this.mode !== "terminal" || !this.ws || this.ws.readyState !== WS_OPEN) {
      throw new Error("Terminal WebSocket is not open");
    }
    this.ws.send(typeof data === "string" ? new TextEncoder().encode(data) : data);
  }

  /** Resize the active Coding/Terminal PTY window (requires `accessMode="control"`). */
  resizeTerminal(cols: number, rows: number): void {
    if (this.accessMode !== "control") {
      throw new Error("Terminal resize is disabled in view mode (requires accessMode='control')");
    }
    if (this.mode !== "terminal" || !this.ws || this.ws.readyState !== WS_OPEN) {
      throw new Error("Terminal WebSocket is not open");
    }
    if (
      !Number.isInteger(cols) ||
      cols < MIN_TERMINAL_COLS ||
      cols > MAX_TERMINAL_COLS ||
      !Number.isInteger(rows) ||
      rows < MIN_TERMINAL_ROWS ||
      rows > MAX_TERMINAL_ROWS
    ) {
      throw new Error(
        `Invalid terminal dimensions (cols must be ${MIN_TERMINAL_COLS}..${MAX_TERMINAL_COLS}, rows must be ${MIN_TERMINAL_ROWS}..${MAX_TERMINAL_ROWS})`
      );
    }
    this.ws.send(JSON.stringify({ type: "resize", cols, rows }));
  }

  /** Send a structured control action (pointer/wheel/keyboard/text) when in `control` mode. */
  sendControlAction(action: ViewerControlAction | Record<string, unknown>): number {
    if (this.accessMode !== "control" || !this.controlChannel || this.controlChannel.readyState !== "open") {
      throw new Error("Control DataChannel is not open (requires accessMode='control')");
    }
    this.sequence += 1;
    this.controlChannel.send(
      JSON.stringify({
        type: "input",
        sequence: this.sequence,
        action,
      })
    );
    return this.sequence;
  }

  /** Convenience helper to inject UTF-8 / CJK text directly via the active control DataChannel. */
  sendTextInput(text: string): number {
    return this.sendControlAction({
      kind: "text",
      event: "insert_text",
      text,
    });
  }

  /** Request a fresh keyframe/display resynchronization on the control DataChannel. */
  requestResync(): number {
    if (this.accessMode !== "control" || !this.controlChannel || this.controlChannel.readyState !== "open") {
      throw new Error("Control DataChannel is not open");
    }
    this.sequence += 1;
    this.controlChannel.send(
      JSON.stringify({
        type: "stream.resync",
        sequence: this.sequence,
      })
    );
    return this.sequence;
  }

  /** Cleanly close the active WebRTC peer or Terminal WebSocket and detach elements. */
  disconnect(): void {
    this.generation += 1;
    if (this.signalingAbort) {
      this.signalingAbort.abort();
      this.signalingAbort = null;
    }
    if (this.pendingTerminalReject) {
      const rej = this.pendingTerminalReject;
      this.pendingTerminalReject = null;
      rej(new SandboxError(499, "connection aborted by client"));
    }
    this.cleanupTransport();
    this.setState("disconnected", "client closed", "normal");
  }

  /**
   * Attach a finalized recording's `/web/recordings/{id}/video.webm` URL
   * directly to an HTML `<video>` element for zero-transcode browser playback.
   */
  static attachRecording(videoElement: VideoElementLike, recordingWebmUrl: string): void {
    const parsed = new URL(recordingWebmUrl, "https://localhost");
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:" && parsed.protocol !== "blob:") {
      throw new Error(`Unsupported recording URL protocol: ${parsed.protocol}`);
    }
    videoElement.srcObject = null;
    videoElement.src = recordingWebmUrl;
    videoElement.controls = true;
    videoElement.playsInline = true;
  }

  private buildSignalingPayload(
    offer: { type: string; sdp: string },
    controlDataChannel: boolean
  ): Record<string, unknown> {
    if (this.mode === "browser") {
      const video: Record<string, unknown> = {
        codec: this.browserVideo.codec ?? "video/VP8",
        width: this.browserVideo.width ?? 1280,
        height: this.browserVideo.height ?? 720,
        max_fps: this.browserVideo.maxFPS ?? 30,
        max_bitrate_kbps: this.browserVideo.maxBitrateKbps ?? 1800,
      };
      const req: Record<string, unknown> = {
        offer: { type: offer.type, sdp: offer.sdp },
        video,
        control_data_channel: controlDataChannel,
      };
      if (this.recordingConsentReference) {
        req.recording_consent_reference = this.recordingConsentReference;
      }
      return req;
    }

    const media: Record<string, unknown> = {
      video_codec: this.desktopMedia.videoCodec ?? "video/VP8",
      width: this.desktopMedia.width ?? 1280,
      height: this.desktopMedia.height ?? 720,
      max_fps: this.desktopMedia.maxFPS ?? 30,
      max_video_bitrate_kbps: this.desktopMedia.maxVideoBitrateKbps ?? 1800,
    };
    if (this.desktopMedia.audioCodec) {
      media.audio_codec = this.desktopMedia.audioCodec;
      media.max_audio_bitrate_kbps = this.desktopMedia.maxAudioBitrateKbps ?? 64;
    }
    const req: Record<string, unknown> = {
      offer: { type: offer.type, sdp: offer.sdp },
      media,
      control_data_channel: controlDataChannel,
    };
    if (this.recordingConsentReference) {
      req.recording_consent_reference = this.recordingConsentReference;
    }
    return req;
  }

  private waitForICEGathering(pc: PeerConnectionLike, signal: AbortSignal): Promise<void> {
    if (pc.iceGatheringState === "complete" || signal.aborted) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      let done = false;
      const finish = () => {
        if (done) {
          return;
        }
        done = true;
        clearTimeout(timer);
        signal.removeEventListener("abort", finish);
        resolve();
      };
      const timer = setTimeout(finish, this.iceGatheringTimeoutMs);
      signal.addEventListener("abort", finish, { once: true });
      const prev = pc.onicegatheringstatechange;
      pc.onicegatheringstatechange = () => {
        prev?.();
        if (pc.iceGatheringState === "complete") {
          finish();
        }
      };
    });
  }

  private cleanupTransport(): void {
    try {
      this.controlChannel?.close();
    } catch {
      // ignore close errors
    }
    this.controlChannel = null;
    try {
      this.pc?.close();
    } catch {
      // ignore close errors
    }
    this.pc = null;
    try {
      this.ws?.close(1000, "client disconnect");
    } catch {
      // ignore close errors
    }
    this.ws = null;
    this.textDecoder = null;
    this.terminalBuffer = "";
    if (this.videoElement) {
      this.videoElement.srcObject = null;
    }
  }
}
