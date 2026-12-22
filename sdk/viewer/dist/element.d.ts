import { type ConnectionGrantLike, type ViewerProtocol, type ViewerState, type ViewerTheme, type ViewerTransportFactories } from "./types.js";
declare const BaseHTMLElement: typeof HTMLElement;
export declare class SandboxViewerElement extends BaseHTMLElement {
    static get observedAttributes(): string[];
    private _pendingGrant;
    private _activeDriver;
    private _protocol;
    private _connectionId;
    private _accessMode;
    private _state;
    private _readOnly;
    private _readOnlyExplicit;
    private _theme;
    private _requireTLS;
    private _clipboardSync;
    private _generation;
    private _isConnectedToDOM;
    private _factories?;
    private _rootEl;
    private _stageEl;
    private _overlayEl;
    private _pillEl;
    private _badgeEl;
    constructor();
    /** Optional transport factory overrides (primarily for testing or custom runtimes). */
    get transportFactories(): ViewerTransportFactories | undefined;
    set transportFactories(factories: ViewerTransportFactories | undefined);
    get state(): ViewerState;
    get protocol(): ViewerProtocol | null;
    /**
     * Standard ConnectionGrant setter. Stores the grant in private memory only
     * (never reflected to DOM attributes) and auto-connects when mounted.
     */
    get grant(): ConnectionGrantLike | null;
    set grant(value: ConnectionGrantLike | null);
    get readOnly(): boolean;
    set readOnly(value: boolean);
    get theme(): ViewerTheme;
    set theme(value: ViewerTheme);
    get requireTLS(): boolean;
    set requireTLS(value: boolean);
    get clipboardSync(): boolean;
    set clipboardSync(value: boolean);
    connectedCallback(): void;
    disconnectedCallback(): void;
    attributeChangedCallback(name: string, _oldVal: string | null, newVal: string | null): void;
    /**
     * Connects the viewer using the provided ConnectionGrant (or previously
     * assigned `.grant`). Consumes and clears the single-use ticket immediately.
     */
    connect(grant?: ConnectionGrantLike): Promise<void>;
    disconnect(): void;
    sendText(text: string): void;
    requestResync(): void;
    enterFullscreen(): Promise<void>;
    exitFullscreen(): Promise<void>;
    focusInput(): void;
    private _prepareStage;
    private _createVideoElement;
    private _syncReadOnlyUI;
    private _setState;
    private _emit;
}
/**
 * Registers `<sandbox-viewer>` in the browser CustomElementRegistry.
 * Safe no-op in Node.js / SSR environments where `customElements` is absent.
 */
export declare function defineSandboxViewer(tagName?: string): typeof SandboxViewerElement;
export {};
