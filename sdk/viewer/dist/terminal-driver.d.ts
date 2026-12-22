import { type ActiveDriver, type DriverCallbacks, type ViewerTheme, type ViewerTransportFactories } from "./types.js";
export interface TerminalDriverOptions {
    container: HTMLElement;
    gatewayURI: string;
    ticket: string;
    readOnly: boolean;
    theme: ViewerTheme;
    factories?: ViewerTransportFactories;
    callbacks: DriverCallbacks;
}
export declare function createTerminalDriver(opts: TerminalDriverOptions): Promise<ActiveDriver>;
