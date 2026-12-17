function unwrapEnvelope(payload) {
    if (payload && typeof payload === "object" && "data" in payload) {
        const obj = payload;
        if (typeof obj.success === "boolean") {
            return obj.data;
        }
        const keys = Object.keys(obj);
        const envelopeKeys = new Set(["code", "message", "success", "data", "time", "latency"]);
        if (keys.every((k) => envelopeKeys.has(k))) {
            return obj.data;
        }
    }
    return payload;
}
function assertNonEmptyString(value, fieldName) {
    if (typeof value !== "string" || !value.trim()) {
        throw new Error(`${fieldName} must be a non-empty string`);
    }
    return value;
}
function validatePositiveGeneration(value, fieldName) {
    if (value === undefined) {
        return undefined;
    }
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
        throw new Error(`${fieldName} must be a positive safe integer`);
    }
    return value;
}
function formatIfMatch(value) {
    if (value === undefined) {
        return undefined;
    }
    if (typeof value === "number") {
        if (!Number.isSafeInteger(value) || value <= 0) {
            throw new Error("ifMatch generation must be a positive safe integer");
        }
        return `"${value}"`;
    }
    if (typeof value === "string") {
        const trimmed = value.trim();
        if (!trimmed) {
            throw new Error("ifMatch must be a non-empty string");
        }
        return trimmed;
    }
    throw new Error("ifMatch must be a non-empty ETag string or positive integer");
}
export class SandboxError extends Error {
    status;
    payload;
    constructor(status, message, payload) {
        super(`sandbox HTTP ${status}: ${message}`);
        this.name = "SandboxError";
        this.status = status;
        this.payload = payload;
    }
    get code() {
        if (this.payload && typeof this.payload === "object" && "code" in this.payload) {
            const val = this.payload.code;
            if (typeof val === "string" && val) {
                return val;
            }
        }
        return undefined;
    }
}
export class SandboxClient {
    endpoint;
    apiToken;
    fetchFn;
    constructor(options = {}) {
        const raw = (options.endpoint ?? "http://127.0.0.1:8080").trim().replace(/\/+$/, "");
        const parsed = new URL(raw);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            throw new Error(`Invalid sandbox endpoint: ${raw}`);
        }
        this.endpoint = raw;
        this.apiToken = options.apiToken?.trim() || undefined;
        this.fetchFn = options.fetchImpl ?? fetch;
    }
    async requestWithMeta(method, path, body, extraHeaders) {
        const headers = { Accept: "application/json" };
        if (this.apiToken) {
            headers.Authorization = `Bearer ${this.apiToken}`;
        }
        if (body !== undefined) {
            headers["Content-Type"] = "application/json";
        }
        if (extraHeaders) {
            Object.assign(headers, extraHeaders);
        }
        const resp = await this.fetchFn(`${this.endpoint}${path}`, {
            method,
            headers,
            body: body !== undefined ? JSON.stringify(body) : undefined,
        });
        const text = await resp.text();
        let parsed = null;
        if (text) {
            try {
                parsed = JSON.parse(text);
            }
            catch {
                parsed = text;
            }
        }
        if (!resp.ok) {
            throw new SandboxError(resp.status, text || resp.statusText, parsed);
        }
        return { data: parsed, headers: resp.headers };
    }
    async request(method, path, body, extraHeaders) {
        const res = await this.requestWithMeta(method, path, body, extraHeaders);
        return res.data;
    }
    health() {
        return this.request("GET", "/health");
    }
    createInstance(spec = {}) {
        return this.request("POST", "/instances", spec);
    }
    listInstances() {
        return this.request("GET", "/instances");
    }
    inspectInstance(id) {
        return this.request("GET", `/instances/${encodeURIComponent(id)}`);
    }
    startInstance(id) {
        return this.request("POST", `/instances/${encodeURIComponent(id)}/start`);
    }
    stopInstance(id) {
        return this.request("POST", `/instances/${encodeURIComponent(id)}/stop`);
    }
    execCommand(id, options) {
        return this.request("POST", `/instances/${encodeURIComponent(id)}/exec`, options);
    }
    removeInstance(id) {
        return this.request("DELETE", `/instances/${encodeURIComponent(id)}`);
    }
    // ---------------------------------------------------------------------------
    // Local Composable Capabilities (/composable/*)
    // ---------------------------------------------------------------------------
    async listCapabilities() {
        const payload = await this.request("GET", "/composable/capabilities");
        const data = unwrapEnvelope(payload);
        return Array.isArray(data) ? data : [];
    }
    async createWorkspace(options) {
        const id = assertNonEmptyString(options.id, "id");
        const { data: payload, headers } = await this.requestWithMeta("POST", "/composable/workspaces", { id, capabilities: [...options.capabilities] });
        const ws = unwrapEnvelope(payload);
        const etag = headers.get("etag") ?? undefined;
        return etag !== undefined ? { ...ws, etag } : ws;
    }
    async listWorkspaces() {
        const payload = await this.request("GET", "/composable/workspaces");
        const data = unwrapEnvelope(payload);
        return Array.isArray(data) ? data : [];
    }
    async inspectWorkspace(workspaceId) {
        const id = assertNonEmptyString(workspaceId, "workspaceId");
        const { data: payload, headers } = await this.requestWithMeta("GET", `/composable/workspaces/${encodeURIComponent(id)}`);
        const ws = unwrapEnvelope(payload);
        const etag = headers.get("etag") ?? undefined;
        return etag !== undefined ? { ...ws, etag } : ws;
    }
    async attachSlot(workspaceId, options) {
        const id = assertNonEmptyString(workspaceId, "workspaceId");
        const capability = assertNonEmptyString(options.capability, "capability");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        const body = { capability };
        if (expectedGeneration !== undefined) {
            body.expected_generation = expectedGeneration;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const payload = await this.request("POST", `/composable/workspaces/${encodeURIComponent(id)}/slots`, body, headers);
        return unwrapEnvelope(payload);
    }
    async detachSlot(workspaceId, capability, options = {}) {
        const id = assertNonEmptyString(workspaceId, "workspaceId");
        const cap = assertNonEmptyString(capability, "capability");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        let path = `/composable/workspaces/${encodeURIComponent(id)}/slots/${encodeURIComponent(cap)}`;
        if (expectedGeneration !== undefined) {
            path += `?expected_generation=${encodeURIComponent(String(expectedGeneration))}`;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const payload = await this.request("DELETE", path, undefined, headers);
        const data = unwrapEnvelope(payload);
        return {
            workspace_id: data?.workspace_id ?? id,
            capability: data?.capability ?? cap,
        };
    }
    async destroyWorkspace(workspaceId, options = {}) {
        const id = assertNonEmptyString(workspaceId, "workspaceId");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        let path = `/composable/workspaces/${encodeURIComponent(id)}`;
        if (expectedGeneration !== undefined) {
            path += `?expected_generation=${encodeURIComponent(String(expectedGeneration))}`;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const payload = await this.request("DELETE", path, undefined, headers);
        const data = unwrapEnvelope(payload);
        return { id: data?.id ?? id };
    }
    async issueSlotGrant(workspaceId, capability) {
        const id = assertNonEmptyString(workspaceId, "workspaceId");
        const cap = assertNonEmptyString(capability, "capability");
        const payload = await this.request("POST", `/composable/workspaces/${encodeURIComponent(id)}/slots/${encodeURIComponent(cap)}/grants`);
        return unwrapEnvelope(payload);
    }
    async revokeGrant(grantId) {
        const id = assertNonEmptyString(grantId, "grantId");
        const payload = await this.request("DELETE", `/composable/grants/${encodeURIComponent(id)}`);
        const data = unwrapEnvelope(payload);
        const rawRevoked = data?.revoked;
        const revoked = rawRevoked === undefined
            ? true
            : rawRevoked === true || String(rawRevoked).toLowerCase() === "true";
        return {
            grant_id: data?.grant_id ?? id,
            revoked,
        };
    }
}
