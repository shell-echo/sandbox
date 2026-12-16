import { SandboxError } from "./client.ts";

export type ViewerMode = "desktop" | "browser" | "terminal";
export type ViewerAccessMode = "view" | "control";
export type ViewerState =
  | "idle"
  | "connecting"
  | "connected"
  | "disconnected"
  | "revoked"
  | "failed";

export const PROTOCOL_DESKTOP = "product-desktop.v1";
export const PROTOCOL_BROWSER_LIVE = "product-browser-live.v1";
export const PROTOCOL_TERMINAL = "product-terminal.v1";
export const TERMINAL_TICKET_SUBPROTOCOL_PREFIX = "product-ticket.";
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
  onStateChange?: (state: ViewerState, detail?: string) => void;
  /** Called when Gateway rejects (401/403) or severs a revoked session. */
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

export interface SandboxViewerSession {
  mode: ViewerMode;
  connectionId: string;
  accessMode: string;
  recordingMode: string;
}

const WS_OPEN = 1;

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
  private readonly accessMode: ViewerAccessMode;
  private readonly videoElement?: VideoElementLike;
  private readonly terminalElement?: TerminalElementLike;
  private readonly onTerminalData?: (text: string, rawBytes: Uint8Array) => void;
  private readonly iceServers?: Array<{ urls: string | string[]; username?: string; credential?: string }>;
  private readonly desktopMedia: DesktopMediaOptions;
  private readonly browserVideo: BrowserVideoOptions;
  private readonly recordingConsentReference?: string;
  private readonly iceGatheringTimeoutMs: number;
  private readonly onStateChange?: (state: ViewerState, detail?: string) => void;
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
  private state: ViewerState = "idle";
  private sequence = 0;

  /** Map a Product ConnectionGrant `protocol_profile` to a viewer transport mode. */
  static modeFromProfile(protocolProfile: string): ViewerMode {
    switch (protocolProfile.trim()) {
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
    } else if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error(`Invalid live gatewayURI (expected https: or http:): ${uri}`);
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
    this.onTerminalData = options.onTerminalData;
    this.iceServers = options.iceServers;
    this.desktopMedia = options.desktopMedia ?? {};
    this.browserVideo = options.browserVideo ?? {};
    this.recordingConsentReference = options.recordingConsentReference?.trim() || undefined;
    this.iceGatheringTimeoutMs = options.iceGatheringTimeoutMs ?? 5000;
    this.onStateChange = options.onStateChange;
    this.onRevoked = options.onRevoked;
    this.onControlAck = options.onControlAck;
    this.fetchFn = options.fetchImpl ?? fetch;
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

  private setState(next: ViewerState, detail?: string): void {
    this.state = next;
    this.onStateChange?.(next, detail);
  }

  /**
   * Establish the live stream against the Gateway:
   *   - Desktop / Browser -> WebRTC SDP Offer/Answer + VP8 `<video>` track
   *   - Coding / Terminal -> PTY WebSocket (`product-terminal.v1`)
   */
  async connect(): Promise<SandboxViewerSession> {
    if (!this.ticket) {
      throw new Error("connectionTicket was already consumed; obtain a fresh ConnectionGrant");
    }
    if (this.pc || this.ws) {
      this.disconnect();
    }
    if (this.mode === "terminal") {
      return this.connectTerminal();
    }
    return this.connectWebRTC();
  }

  private connectTerminal(): Promise<SandboxViewerSession> {
    this.setState("connecting");
    const ticket = this.ticket!;
    this.ticket = null;
    this.textDecoder = new TextDecoder("utf-8", { fatal: false });

    const ws = this.wsFactory(this.gatewayURI, [
      PROTOCOL_TERMINAL,
      `${TERMINAL_TICKET_SUBPROTOCOL_PREFIX}${ticket}`,
    ]);
    ws.binaryType = "arraybuffer";
    this.ws = ws;

    return new Promise<SandboxViewerSession>((resolve, reject) => {
      let settled = false;

      ws.onopen = () => {
        settled = true;
        this.setState("connected");
        resolve({
          mode: "terminal",
          connectionId: this.grantConnectionId,
          accessMode: this.accessMode,
          recordingMode: "disabled",
        });
      };

      ws.onmessage = (event) => {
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
          this.terminalElement.textContent = (this.terminalElement.textContent ?? "") + text;
          if (typeof this.terminalElement.scrollHeight === "number") {
            this.terminalElement.scrollTop = this.terminalElement.scrollHeight;
          }
        }
        this.onTerminalData?.(text, rawBytes);
      };

      ws.onclose = (event) => {
        const code = event?.code ?? 1000;
        const reason = event?.reason || `ws close ${code}`;
        this.ws = null;
        if (!settled) {
          settled = true;
          if (code === 1008 || code === 4401 || code === 4403) {
            this.setState("revoked", reason);
            this.onRevoked?.(reason);
          } else {
            this.setState("failed", reason);
          }
          reject(new SandboxError(code === 1008 ? 403 : 503, reason));
          return;
        }
        if (code === 1008 || code === 4401 || code === 4403) {
          this.setState("revoked", reason);
          this.onRevoked?.(reason);
        } else if (this.state === "connected") {
          this.setState("disconnected", reason);
        }
      };

      ws.onerror = () => {
        if (!settled) {
          settled = true;
          this.ws = null;
          this.setState("failed", "terminal websocket error");
          reject(new SandboxError(503, "terminal websocket error"));
        }
      };
    });
  }

  private async connectWebRTC(): Promise<SandboxViewerSession> {
    this.setState("connecting");

    const pc = this.pcFactory(this.iceServers ? { iceServers: this.iceServers } : {});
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
      if (!this.videoElement) {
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
        void this.videoElement.play?.();
      }
    };

    pc.onconnectionstatechange = () => {
      const cs = pc.connectionState;
      if (cs === "connected") {
        this.setState("connected");
      } else if (cs === "failed") {
        this.setState("failed", "webrtc peer failed");
      } else if (cs === "closed" || cs === "disconnected") {
        if (this.state === "connected") {
          this.setState("disconnected", cs);
        }
      }
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await this.waitForICEGathering(pc);

    const localOffer = pc.localDescription ?? offer;
    const payload = this.buildSignalingPayload(localOffer, wantControl);

    // Consume single-use ticket immediately before network call.
    const ticket = this.ticket!;
    this.ticket = null;

    const resp = await this.fetchFn(this.gatewayURI, {
      method: "POST",
      credentials: "omit",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Ticket ${ticket}`,
      },
      body: JSON.stringify(payload),
    });

    const text = await resp.text();
    if (!resp.ok) {
      this.cleanupTransport();
      if (resp.status === 401 || resp.status === 403) {
        const reason = `HTTP ${resp.status}: access denied or session revoked`;
        this.setState("revoked", reason);
        this.onRevoked?.(reason);
      } else {
        this.setState("failed", `HTTP ${resp.status}`);
      }
      throw new SandboxError(resp.status, text || resp.statusText);
    }

    const answerDoc = JSON.parse(text) as {
      answer: { type: string; sdp: string };
      connection_id: string;
      access_mode: string;
      recording_mode: string;
    };
    await pc.setRemoteDescription(answerDoc.answer);

    return {
      mode: this.mode,
      connectionId: answerDoc.connection_id,
      accessMode: answerDoc.access_mode,
      recordingMode: answerDoc.recording_mode,
    };
  }

  /** Send keyboard/shell bytes to an active Coding/Terminal PTY WebSocket. */
  sendTerminalInput(data: string | Uint8Array): void {
    if (this.mode !== "terminal" || !this.ws || this.ws.readyState !== WS_OPEN) {
      throw new Error("Terminal WebSocket is not open");
    }
    this.ws.send(typeof data === "string" ? new TextEncoder().encode(data) : data);
  }

  /** Send a structured control action (mouse/keyboard/clipboard) when in `control` mode. */
  sendControlAction(action: Record<string, unknown>): number {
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
    this.cleanupTransport();
    this.setState("disconnected", "client closed");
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

  private waitForICEGathering(pc: PeerConnectionLike): Promise<void> {
    if (pc.iceGatheringState === "complete") {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, this.iceGatheringTimeoutMs);
      const prev = pc.onicegatheringstatechange;
      pc.onicegatheringstatechange = () => {
        prev?.();
        if (pc.iceGatheringState === "complete") {
          clearTimeout(timer);
          resolve();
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
    if (this.videoElement) {
      this.videoElement.srcObject = null;
    }
  }
}
