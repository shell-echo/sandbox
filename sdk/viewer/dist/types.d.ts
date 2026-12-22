import type { NoVNCRFBInstance, NoVNCRFBOptions } from "@novnc/novnc";
export declare const PROTOCOL_RFB = "product-rfb.v1";
export declare const PROTOCOL_DESKTOP = "product-desktop.v1";
export declare const PROTOCOL_BROWSER_LIVE = "product-browser-live.v1";
export declare const PROTOCOL_TERMINAL = "product-terminal.v1";
export declare const TICKET_SUBPROTOCOL_PREFIX = "product-ticket.";
export declare const DESKTOP_CONTROL_CHANNEL = "product-desktop-control.v1";
export declare const BROWSER_CONTROL_CHANNEL = "product-browser-control.v1";
export type ViewerProtocol = typeof PROTOCOL_RFB | typeof PROTOCOL_DESKTOP | typeof PROTOCOL_BROWSER_LIVE | typeof PROTOCOL_TERMINAL;
export type ViewerTheme = "light" | "dark" | "auto";
export type ViewerAccessMode = "view" | "control";
export type ViewerState = "idle" | "connecting" | "connected" | "disconnected" | "revoked" | "failed";
export type ViewerDisconnectReason = "normal" | "revoked" | "expired" | "network" | "unavailable";
export interface ConnectionGrantLike {
    connection_id?: string;
    session_id?: string;
    protocol_profile: string;
    access_mode?: string;
    gateway_uri: string;
    connection_ticket: string;
    expires_at?: string;
}
export interface SandboxStateDetail {
    state: ViewerState;
    protocol: ViewerProtocol | null;
    accessMode: ViewerAccessMode;
    readOnly: boolean;
    detail?: string;
    reason?: ViewerDisconnectReason;
}
export interface SandboxRevokedDetail {
    reason: string;
    protocol: ViewerProtocol | null;
    connectionId: string;
}
export interface SandboxMetricsDetail {
    protocol: ViewerProtocol;
    resolution: {
        width: number;
        height: number;
    } | null;
    rttMs: number | null;
}
export interface SandboxClipboardDetail {
    text: string;
    direction: "remote" | "local";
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
export interface DataChannelLike {
    readonly readyState: string;
    onmessage: ((event: {
        data: string;
    }) => void) | null;
    onclose: (() => void) | null;
    send(data: string): void;
    close(): void;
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
    getStats?(): Promise<Iterable<[string, Record<string, unknown>]>>;
    close(): void;
}
export interface TerminalLike {
    readonly cols: number;
    readonly rows: number;
    loadAddon(addon: unknown): void;
    open(parent: HTMLElement): void;
    write(data: string | Uint8Array): void;
    onData(listener: (data: string) => void): {
        dispose(): void;
    };
    focus(): void;
    dispose(): void;
}
export interface FitAddonLike {
    fit(): void;
}
export interface ViewerTransportFactories {
    createRFB?: (target: HTMLElement, url: string, options: NoVNCRFBOptions) => Promise<NoVNCRFBInstance> | NoVNCRFBInstance;
    createTerminal?: (theme: ViewerTheme) => Promise<{
        term: TerminalLike;
        fitAddon: FitAddonLike;
    }> | {
        term: TerminalLike;
        fitAddon: FitAddonLike;
    };
    createWebSocket?: (url: string, protocols: string[]) => WebSocketLike;
    createPeerConnection?: (config: {
        iceServers?: unknown[];
    }) => PeerConnectionLike;
    fetchImpl?: typeof fetch;
}
export interface ActiveDriver {
    readonly protocol: ViewerProtocol;
    setReadOnly(readOnly: boolean): void;
    setTheme(theme: ViewerTheme): void;
    sendText(text: string): void;
    requestResync(): void;
    focusInput(): void;
    disconnect(): void;
}
export interface DriverCallbacks {
    onState: (state: ViewerState, detail?: string, reason?: ViewerDisconnectReason) => void;
    onRevoked: (reason: string) => void;
    onMetrics: (metrics: SandboxMetricsDetail) => void;
    onClipboard: (clipboard: SandboxClipboardDetail) => void;
}
