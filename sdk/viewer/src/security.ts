import {
  PROTOCOL_BROWSER_LIVE,
  PROTOCOL_DESKTOP,
  PROTOCOL_RFB,
  PROTOCOL_TERMINAL,
  type ViewerProtocol,
} from "./types.js";

export function isLoopbackHost(hostname: string): boolean {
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

export function normalizeProtocol(raw: string): ViewerProtocol {
  const p = raw.trim();
  switch (p) {
    case PROTOCOL_RFB:
    case PROTOCOL_DESKTOP:
    case PROTOCOL_BROWSER_LIVE:
    case PROTOCOL_TERMINAL:
      return p;
    default:
      throw new Error(`Unsupported sandbox protocol_profile: ${sanitizeReason(p, "unknown")}`);
  }
}

export function validateGatewayURI(uri: string, transport: "ws" | "http", requireTLS: boolean): string {
  const trimmed = uri.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid gateway_uri");
  }
  if (parsed.username || parsed.password) {
    throw new Error("gateway_uri must not contain embedded credentials");
  }
  if (transport === "ws") {
    if (parsed.protocol !== "wss:" && parsed.protocol !== "ws:") {
      throw new Error("Invalid WebSocket gateway_uri (expected ws: or wss:)");
    }
    if (parsed.protocol === "ws:" && (requireTLS || !isLoopbackHost(parsed.hostname))) {
      throw new Error(`Refusing cleartext ws: to non-loopback or TLS-required host ${parsed.hostname}`);
    }
  } else {
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("Invalid HTTP gateway_uri (expected http: or https:)");
    }
    if (parsed.protocol === "http:" && (requireTLS || !isLoopbackHost(parsed.hostname))) {
      throw new Error(`Refusing cleartext http: to non-loopback or TLS-required host ${parsed.hostname}`);
    }
  }
  return trimmed;
}

/**
 * Redacts ticket material, strips control characters, and truncates diagnostic
 * text before surfacing it in UI textContent or CustomEvent payloads.
 */
export function sanitizeReason(raw: unknown, fallback: string): string {
  if (typeof raw !== "string") {
    return fallback;
  }
  const cleaned = raw
    .replace(/product-ticket\.[A-Za-z0-9._~-]+/gi, "product-ticket.[redacted]")
    .replace(/Ticket\s+[A-Za-z0-9._~-]+/gi, "Ticket [redacted]")
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, " ")
    .trim();
  if (!cleaned) {
    return fallback;
  }
  return cleaned.length > 120 ? cleaned.slice(0, 120) : cleaned;
}

export function isRevocationCloseCode(code: number | undefined): boolean {
  return code === 1008 || code === 4401 || code === 4403;
}
