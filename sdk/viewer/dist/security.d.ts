import { type ViewerProtocol } from "./types.js";
export declare function isLoopbackHost(hostname: string): boolean;
export declare function normalizeProtocol(raw: string): ViewerProtocol;
export declare function validateGatewayURI(uri: string, transport: "ws" | "http", requireTLS: boolean): string;
/**
 * Redacts ticket material, strips control characters, and truncates diagnostic
 * text before surfacing it in UI textContent or CustomEvent payloads.
 */
export declare function sanitizeReason(raw: unknown, fallback: string): string;
export declare function isRevocationCloseCode(code: number | undefined): boolean;
