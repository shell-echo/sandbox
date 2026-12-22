export type ViewerMode = "desktop" | "browser" | "terminal";
export type ViewerAccessMode = "view" | "control";
export type ViewerState = "idle" | "connecting" | "connected" | "disconnected" | "revoked" | "failed";
export type ViewerDisconnectReason = "normal" | "revoked" | "expired" | "network" | "unavailable";
export declare const PROTOCOL_RFB = "product-rfb.v1";
export declare const PROTOCOL_DESKTOP = "product-desktop.v1";
export declare const PROTOCOL_BROWSER_LIVE = "product-browser-live.v1";
export declare const PROTOCOL_TERMINAL = "product-terminal.v1";
export declare const TERMINAL_TICKET_SUBPROTOCOL_PREFIX = "product-ticket.";
export declare const RFB_TICKET_SUBPROTOCOL_PREFIX = "product-ticket.";
export declare const DESKTOP_CONTROL_CHANNEL = "product-desktop-control.v1";
export declare const BROWSER_CONTROL_CHANNEL = "product-browser-control.v1";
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
    localDescription: {
        type: string;
        sdp: string;
    } | null;
    ontrack: ((event: {
        streams?: unknown[];
        track?: unknown;
    }) => void) | null;
    onconnectionstatechange: (() => void) | null;
    onicegatheringstatechange: (() => void) | null;
    addTransceiver(kind: string, init?: {
        direction?: string;
    }): unknown;
    createDataChannel(label: string, init?: {
        ordered?: boolean;
    }): DataChannelLike;
    createOffer(): Promise<{
        type: string;
        sdp: string;
    }>;
    setLocalDescription(desc: {
        type: string;
        sdp: string;
    }): Promise<void>;
    setRemoteDescription(desc: {
        type: string;
        sdp: string;
    }): Promise<void>;
    close(): void;
}
export interface DataChannelLike {
    readonly readyState: string;
    onmessage: ((event: {
        data: string;
    }) => void) | null;
    onclose: (() => void) | null;
    send(data: string): void;
    close(): void;
}
export interface WebSocketLike {
    readonly readyState: number;
    binaryType: string;
    onopen: (() => void) | null;
    onmessage: ((event: {
        data: unknown;
    }) => void) | null;
    onclose: ((event: {
        code?: number;
        reason?: string;
    }) => void) | null;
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
    iceServers?: Array<{
        urls: string | string[];
        username?: string;
        credential?: string;
    }>;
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
    onControlAck?: (ack: {
        type: string;
        sequence: number;
        ok: boolean;
        text?: string;
    }) => void;
    /** Injectable fetch implementation (defaults to global fetch). */
    fetchImpl?: typeof fetch;
    /** Injectable RTCPeerConnection factory for tests or custom WebRTC runtimes. */
    peerConnectionFactory?: (config: {
        iceServers?: unknown[];
    }) => PeerConnectionLike;
    /** Injectable WebSocket factory for tests or custom runtimes (Coding/Terminal mode). */
    webSocketFactory?: (url: string, protocols: string[]) => WebSocketLike;
}
export type FromGrantViewerOptions = Omit<SandboxViewerOptions, "gatewayURI" | "connectionTicket" | "mode" | "accessMode"> & {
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
export type ViewerControlAction = ViewerPointerAction | ViewerWheelAction | ViewerKeyboardAction | ViewerTextAction;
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
/**
 * Zero-dependency unified live viewer for sandbox.
 *
 * Call `SandboxViewer.fromGrant(grant, options)` so your UI never needs to
 * branch on Desktop vs. Browser vs. Coding:
 *   - `product-desktop.v1`      -> WebRTC VP8 video (browser-native decoding)
 *   - `product-browser-live.v1` -> WebRTC VP8 video (browser-native decoding)
 *   - `product-terminal.v1`     -> Lightweight PTY WebSocket text stream (zero video load)
 */
export declare class SandboxViewer {
    private readonly gatewayURI;
    private ticket;
    readonly mode: ViewerMode;
    private accessMode;
    private readonly videoElement?;
    private readonly terminalElement?;
    private readonly maxTerminalBufferChars;
    private readonly onTerminalData?;
    private readonly iceServers?;
    private readonly desktopMedia;
    private readonly browserVideo;
    private readonly recordingConsentReference?;
    private readonly iceGatheringTimeoutMs;
    private readonly onStateChange?;
    private readonly onRevoked?;
    private readonly onControlAck?;
    private readonly fetchFn;
    private readonly pcFactory;
    private readonly wsFactory;
    private readonly grantConnectionId;
    private pc;
    private controlChannel;
    private ws;
    private textDecoder;
    private terminalBuffer;
    private signalingAbort;
    private pendingTerminalReject;
    private generation;
    private state;
    private sequence;
    /** Map a Product ConnectionGrant `protocol_profile` to a viewer transport mode. */
    static modeFromProfile(protocolProfile: string): ViewerMode;
    /**
     * Create a unified viewer directly from a Product API `ConnectionGrant`.
     * Automatically selects WebRTC (Desktop/Browser) or PTY WebSocket (Coding)
     * based on `grant.protocol_profile`.
     */
    static fromGrant(grant: ConnectionGrantLike, options?: FromGrantViewerOptions): SandboxViewer;
    constructor(options: SandboxViewerOptions);
    get currentState(): ViewerState;
    private setState;
    /**
     * Establish the live stream against the Gateway:
     *   - Desktop / Browser -> WebRTC SDP Offer/Answer + VP8 `<video>` track
     *   - Coding / Terminal -> PTY WebSocket (`product-terminal.v1`)
     *
     * Each ConnectionGrant ticket is single-use and consumed synchronously before
     * async signaling starts; reconnecting requires requesting a fresh grant.
     */
    connect(): Promise<SandboxViewerSession>;
    private connectTerminal;
    private connectWebRTC;
    /** Send keyboard/shell bytes to an active Coding/Terminal PTY WebSocket. */
    sendTerminalInput(data: string | Uint8Array): void;
    /** Resize the active Coding/Terminal PTY window (requires `accessMode="control"`). */
    resizeTerminal(cols: number, rows: number): void;
    /** Send a structured control action (pointer/wheel/keyboard/text) when in `control` mode. */
    sendControlAction(action: ViewerControlAction | Record<string, unknown>): number;
    /** Convenience helper to inject UTF-8 / CJK text directly via the active control DataChannel. */
    sendTextInput(text: string): number;
    /** Request a fresh keyframe/display resynchronization on the control DataChannel. */
    requestResync(): number;
    /** Cleanly close the active WebRTC peer or Terminal WebSocket and detach elements. */
    disconnect(): void;
    /**
     * Attach a finalized recording's `/web/recordings/{id}/video.webm` URL
     * directly to an HTML `<video>` element for zero-transcode browser playback.
     */
    static attachRecording(videoElement: VideoElementLike, recordingWebmUrl: string): void;
    private buildSignalingPayload;
    private waitForICEGathering;
    private cleanupTransport;
}
