declare module "virtual:xterm-css" {
  const css: string;
  export default css;
}

declare module "@novnc/novnc" {
  export interface NoVNCCursorLike {
    attach?: (...args: unknown[]) => void;
    detach?: (...args: unknown[]) => void;
    move?: (...args: unknown[]) => void;
    change?: (rgba: Uint8ClampedArray | null, hotx: number, hoty: number, w: number, h: number) => void;
    clear?: () => void;
  }

  export interface NoVNCDisplayLike {
    scale?: number;
    autoscale?: (containerWidth: number, containerHeight: number) => void;
  }

  export interface NoVNCSockLike {
    _websocket?: WebSocket | null;
  }

  export interface NoVNCRFBInstance {
    viewOnly: boolean;
    scaleViewport: boolean;
    resizeSession: boolean;
    clipViewport: boolean;
    showDotCursor: boolean;
    background: string;
    qualityLevel: number;
    compressionLevel: number;
    _cursor?: NoVNCCursorLike;
    _canvas?: HTMLCanvasElement | null;
    _display?: NoVNCDisplayLike;
    _fbWidth?: number;
    _fbHeight?: number;
    _sock?: NoVNCSockLike;
    addEventListener(type: string, listener: (evt: CustomEvent<Record<string, unknown>>) => void, options?: AddEventListenerOptions): void;
    removeEventListener(type: string, listener: (evt: CustomEvent<Record<string, unknown>>) => void): void;
    disconnect(): void;
    focus(options?: FocusOptions): void;
    blur(): void;
    sendKey(keysym: number, code?: string | null, down?: boolean): void;
    clipboardPasteFrom(text: string): void;
  }

  export interface NoVNCRFBOptions {
    wsProtocols?: string[];
    shared?: boolean;
    credentials?: Record<string, string>;
  }

  export interface NoVNCRFBConstructor {
    new (target: HTMLElement, url: string, options?: NoVNCRFBOptions): NoVNCRFBInstance;
  }

  const RFB: NoVNCRFBConstructor;
  export default RFB;
}
