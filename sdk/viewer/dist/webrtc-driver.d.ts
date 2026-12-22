import { PROTOCOL_DESKTOP, type ActiveDriver, type DriverCallbacks, type ViewerTransportFactories } from "./types.js";
export interface WebRTCDriverOptions {
    videoElement: HTMLVideoElement;
    protocol: typeof PROTOCOL_DESKTOP | "product-browser-live.v1";
    gatewayURI: string;
    ticket: string;
    readOnly: boolean;
    factories?: ViewerTransportFactories;
    callbacks: DriverCallbacks;
}
export declare function createWebRTCDriver(opts: WebRTCDriverOptions): Promise<ActiveDriver>;
