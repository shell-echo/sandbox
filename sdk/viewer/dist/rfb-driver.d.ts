import { type ActiveDriver, type DriverCallbacks, type ViewerTheme, type ViewerTransportFactories } from "./types.js";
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
export declare function createRFBDriver(opts: RFBDriverOptions): Promise<ActiveDriver>;
