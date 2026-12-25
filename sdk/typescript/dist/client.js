const CAPABILITY_ID_RE = /^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const MAX_EXEC_TIMEOUT_SECONDS = 300;
function validateAccessMode(value) {
    if (value === undefined) {
        return undefined;
    }
    if (value !== "view" && value !== "control") {
        throw new Error(`accessMode must be 'view' or 'control', got ${String(value)}`);
    }
    return value;
}
function unwrapEnvelope(payload, status = 200) {
    if (payload && typeof payload === "object") {
        const obj = payload;
        if (obj.success === false) {
            const msg = (typeof obj.message === "string" && obj.message) ||
                (typeof obj.code === "string" && obj.code) ||
                "request failed";
            throw new SandboxError(status, msg, payload);
        }
        if ("data" in obj) {
            if (obj.success === true) {
                return obj.data;
            }
            const keys = Object.keys(obj);
            const envelopeKeys = new Set(["code", "message", "success", "data", "time", "latency"]);
            if (keys.every((k) => envelopeKeys.has(k))) {
                return obj.data;
            }
        }
    }
    return payload;
}
function assertSafePathSegment(value, fieldName) {
    if (typeof value !== "string" ||
        !value ||
        value === "." ||
        value === ".." ||
        !SAFE_SEGMENT_RE.test(value)) {
        throw new Error(`${fieldName} must be a safe single path segment (not '.', '..', or containing slashes)`);
    }
    return value;
}
function assertValidCapabilityId(value, fieldName = "capability") {
    if (typeof value !== "string" || !CAPABILITY_ID_RE.test(value)) {
        throw new Error(`${fieldName} must match ^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`);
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
    timeoutMs;
    constructor(options = {}) {
        const raw = (options.endpoint ?? "http://127.0.0.1:8080").trim().replace(/\/+$/, "");
        const parsed = new URL(raw);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            throw new Error(`Invalid sandbox endpoint: ${raw}`);
        }
        if (options.timeoutMs !== undefined &&
            (typeof options.timeoutMs !== "number" || !Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0)) {
            throw new Error("timeoutMs must be a positive finite number");
        }
        const apiToken = options.apiToken?.trim() || undefined;
        if (apiToken && parsed.protocol === "http:" && !options.allowInsecureHttp) {
            const host = parsed.hostname.toLowerCase();
            const isIPv4Loopback = /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(host);
            const isLoopback = host === "localhost" || host === "::1" || host === "[::1]" || isIPv4Loopback;
            if (!isLoopback) {
                throw new Error("Refusing to send apiToken over non-loopback plaintext http:// (use https:// or pass allowInsecureHttp: true)");
            }
        }
        this.endpoint = raw;
        this.apiToken = apiToken;
        this.fetchFn = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
        this.timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    }
    async requestWithMeta(method, path, body, extraHeaders, redirectMode, timeoutMsOverride) {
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
        const effectiveTimeoutMs = timeoutMsOverride ?? this.timeoutMs;
        const signal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
            ? AbortSignal.timeout(effectiveTimeoutMs)
            : undefined;
        const init = {
            method,
            headers,
            body: body !== undefined ? JSON.stringify(body) : undefined,
            redirect: redirectMode ?? "error",
            signal,
        };
        const resp = await this.fetchFn(`${this.endpoint}${path}`, init);
        const text = await resp.text();
        let parsed = null;
        if (text) {
            try {
                parsed = JSON.parse(text);
            }
            catch {
                if (resp.ok) {
                    throw new SandboxError(resp.status, "invalid JSON response", text);
                }
                parsed = text;
            }
        }
        if (!resp.ok) {
            throw new SandboxError(resp.status, text || resp.statusText, parsed);
        }
        return { data: parsed, headers: resp.headers, status: resp.status };
    }
    async request(method, path, body, extraHeaders, redirectMode, timeoutMsOverride) {
        const res = await this.requestWithMeta(method, path, body, extraHeaders, redirectMode, timeoutMsOverride);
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
        const safeId = assertSafePathSegment(id, "id");
        return this.request("GET", `/instances/${encodeURIComponent(safeId)}`);
    }
    startInstance(id) {
        const safeId = assertSafePathSegment(id, "id");
        return this.request("POST", `/instances/${encodeURIComponent(safeId)}/start`);
    }
    stopInstance(id) {
        const safeId = assertSafePathSegment(id, "id");
        return this.request("POST", `/instances/${encodeURIComponent(safeId)}/stop`);
    }
    execCommand(id, options) {
        const safeId = assertSafePathSegment(id, "id");
        const rawSec = typeof options.timeout_seconds === "number" && Number.isFinite(options.timeout_seconds)
            ? options.timeout_seconds
            : 30;
        const clampedSec = Math.max(1, Math.min(Math.trunc(rawSec), MAX_EXEC_TIMEOUT_SECONDS));
        const execTimeoutMs = Math.max(this.timeoutMs, clampedSec * 1000 + 15_000);
        const payload = options.timeout_seconds !== undefined ? { ...options, timeout_seconds: clampedSec } : options;
        return this.request("POST", `/instances/${encodeURIComponent(safeId)}/exec`, payload, undefined, undefined, execTimeoutMs);
    }
    removeInstance(id) {
        const safeId = assertSafePathSegment(id, "id");
        return this.request("DELETE", `/instances/${encodeURIComponent(safeId)}`);
    }
    async startExecJob(id, options) {
        const safeId = assertSafePathSegment(id, "id");
        const payloadBody = { ...options };
        if (payloadBody.timeout_seconds !== undefined) {
            const rawSec = typeof payloadBody.timeout_seconds === "number" &&
                Number.isFinite(payloadBody.timeout_seconds)
                ? payloadBody.timeout_seconds
                : 30;
            payloadBody.timeout_seconds = Math.max(1, Math.min(Math.trunc(rawSec), MAX_EXEC_TIMEOUT_SECONDS));
        }
        if (payloadBody.idle_timeout_seconds !== undefined) {
            const rawIdle = typeof payloadBody.idle_timeout_seconds === "number" &&
                Number.isFinite(payloadBody.idle_timeout_seconds)
                ? payloadBody.idle_timeout_seconds
                : 0;
            payloadBody.idle_timeout_seconds = Math.max(0, Math.min(Math.trunc(rawIdle), MAX_EXEC_TIMEOUT_SECONDS));
        }
        const { data: payload, status } = await this.requestWithMeta("POST", `/instances/${encodeURIComponent(safeId)}/exec/jobs`, payloadBody);
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid exec job payload");
        }
        return data;
    }
    async pollExecJob(id, jobId, afterSeq = 0) {
        const safeId = assertSafePathSegment(id, "id");
        const safeJobId = assertSafePathSegment(jobId, "jobId");
        if (!Number.isSafeInteger(afterSeq) || afterSeq < 0) {
            throw new Error("afterSeq must be a non-negative safe integer");
        }
        const query = afterSeq > 0 ? `?after_seq=${encodeURIComponent(String(afterSeq))}` : "";
        const { data: payload, status } = await this.requestWithMeta("GET", `/instances/${encodeURIComponent(safeId)}/exec/jobs/${encodeURIComponent(safeJobId)}${query}`);
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid exec job payload");
        }
        return data;
    }
    async cancelExecJob(id, jobId) {
        const safeId = assertSafePathSegment(id, "id");
        const safeJobId = assertSafePathSegment(jobId, "jobId");
        const { data: payload, status } = await this.requestWithMeta("POST", `/instances/${encodeURIComponent(safeId)}/exec/jobs/${encodeURIComponent(safeJobId)}/cancel`);
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid exec job payload");
        }
        return data;
    }
    async *streamExecJob(id, jobId, options = {}) {
        const safeId = assertSafePathSegment(id, "id");
        const safeJobId = assertSafePathSegment(jobId, "jobId");
        const afterSeq = options.afterSeq ?? 0;
        if (!Number.isSafeInteger(afterSeq) || afterSeq < 0) {
            throw new Error("afterSeq must be a non-negative safe integer");
        }
        const headers = { Accept: "text/event-stream" };
        if (this.apiToken) {
            headers.Authorization = `Bearer ${this.apiToken}`;
        }
        const query = afterSeq > 0 ? `?after_seq=${encodeURIComponent(String(afterSeq))}` : "";
        const resp = await this.fetchFn(`${this.endpoint}/instances/${encodeURIComponent(safeId)}/exec/jobs/${encodeURIComponent(safeJobId)}/stream${query}`, {
            method: "GET",
            headers,
            redirect: "error",
            signal: options.signal,
        });
        if (!resp.ok) {
            const text = await resp.text();
            let parsed = text;
            if (text) {
                try {
                    parsed = JSON.parse(text);
                }
                catch {
                    parsed = text;
                }
            }
            throw new SandboxError(resp.status, text || resp.statusText, parsed);
        }
        if (!resp.body) {
            return;
        }
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let eventName = "";
        let eventId;
        let dataLines = [];
        const flushEvent = () => {
            if (dataLines.length === 0) {
                eventName = "";
                eventId = undefined;
                return null;
            }
            const rawData = dataLines.join("\n");
            const name = eventName || "message";
            const curId = eventId;
            eventName = "";
            eventId = undefined;
            dataLines = [];
            if (name !== "chunk" && name !== "done") {
                return null;
            }
            let parsed;
            try {
                parsed = JSON.parse(rawData);
            }
            catch {
                throw new SandboxError(resp.status, "invalid JSON in SSE event", rawData);
            }
            if (name === "chunk") {
                return { event: "chunk", id: curId, data: parsed };
            }
            return { event: "done", id: curId, data: parsed };
        };
        try {
            while (true) {
                const { value, done } = await reader.read();
                if (done) {
                    buffer += decoder.decode();
                    break;
                }
                buffer += decoder.decode(value, { stream: true });
                let nl;
                while ((nl = buffer.indexOf("\n")) !== -1) {
                    const line = buffer.slice(0, nl).replace(/\r$/, "");
                    buffer = buffer.slice(nl + 1);
                    if (line === "") {
                        const evt = flushEvent();
                        if (evt) {
                            yield evt;
                        }
                        continue;
                    }
                    if (line.startsWith(":")) {
                        continue;
                    }
                    if (line.startsWith("event:")) {
                        eventName = line.slice(6).trim();
                    }
                    else if (line.startsWith("id:")) {
                        const parsedId = Number(line.slice(3).trim());
                        if (Number.isSafeInteger(parsedId) && parsedId >= 0) {
                            eventId = parsedId;
                        }
                    }
                    else if (line.startsWith("data:")) {
                        dataLines.push(line.slice(5).trimStart());
                    }
                }
            }
            const tail = flushEvent();
            if (tail) {
                yield tail;
            }
        }
        finally {
            reader.releaseLock();
        }
    }
    async createCodeContext(id, spec = {}) {
        const safeId = assertSafePathSegment(id, "id");
        const payload = {
            language: spec.language ?? "python",
        };
        if (spec.cwd) {
            payload.cwd = spec.cwd;
        }
        if (spec.env) {
            payload.env = spec.env;
        }
        const { data: respPayload, status } = await this.requestWithMeta("POST", `/instances/${encodeURIComponent(safeId)}/code/contexts`, payload);
        const data = unwrapEnvelope(respPayload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid code context payload");
        }
        return data;
    }
    async listCodeContexts(id) {
        const safeId = assertSafePathSegment(id, "id");
        const { data: respPayload, status } = await this.requestWithMeta("GET", `/instances/${encodeURIComponent(safeId)}/code/contexts`);
        const data = unwrapEnvelope(respPayload, status);
        if (!Array.isArray(data)) {
            throw new Error("sandbox returned invalid code contexts payload");
        }
        return data;
    }
    async executeCode(id, contextId, code, options = {}) {
        const safeId = assertSafePathSegment(id, "id");
        const safeCtxId = assertSafePathSegment(contextId, "contextId");
        const payload = { code };
        let effectiveTimeoutMs = Math.max(this.timeoutMs, 45_000);
        if (options.timeoutSeconds !== undefined) {
            if (typeof options.timeoutSeconds !== "number" || !Number.isFinite(options.timeoutSeconds)) {
                throw new Error("timeoutSeconds must be a finite number");
            }
            const clamped = Math.max(1, Math.min(Math.trunc(options.timeoutSeconds), MAX_EXEC_TIMEOUT_SECONDS));
            payload.timeout_seconds = clamped;
            effectiveTimeoutMs = Math.max(this.timeoutMs, (clamped + 15) * 1000);
        }
        const { data: respPayload, status } = await this.requestWithMeta("POST", `/instances/${encodeURIComponent(safeId)}/code/contexts/${encodeURIComponent(safeCtxId)}/execute`, payload, undefined, undefined, effectiveTimeoutMs);
        const data = unwrapEnvelope(respPayload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid code execution payload");
        }
        return data;
    }
    async resetCodeContext(id, contextId) {
        const safeId = assertSafePathSegment(id, "id");
        const safeCtxId = assertSafePathSegment(contextId, "contextId");
        const { data: respPayload, status } = await this.requestWithMeta("POST", `/instances/${encodeURIComponent(safeId)}/code/contexts/${encodeURIComponent(safeCtxId)}/reset`);
        const data = unwrapEnvelope(respPayload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid code context payload");
        }
        return data;
    }
    async deleteCodeContext(id, contextId) {
        const safeId = assertSafePathSegment(id, "id");
        const safeCtxId = assertSafePathSegment(contextId, "contextId");
        const { data: respPayload, status } = await this.requestWithMeta("DELETE", `/instances/${encodeURIComponent(safeId)}/code/contexts/${encodeURIComponent(safeCtxId)}`);
        const data = unwrapEnvelope(respPayload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid code context delete payload");
        }
        return data;
    }
    // ---------------------------------------------------------------------------
    // Local Composable Capabilities (/composable/*)
    // ---------------------------------------------------------------------------
    async listCapabilities() {
        const { data: payload, status } = await this.requestWithMeta("GET", "/composable/capabilities", undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!Array.isArray(data)) {
            throw new Error("sandbox returned invalid capabilities payload");
        }
        return data;
    }
    async listNetworkPolicies() {
        const { data: payload, status } = await this.requestWithMeta("GET", "/composable/network-policies", undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!Array.isArray(data)) {
            throw new Error("sandbox returned invalid network policies payload");
        }
        return data;
    }
    async createWorkspace(options) {
        const id = assertSafePathSegment(options.id, "id");
        const capabilities = options.capabilities.map((cap) => assertValidCapabilityId(cap, "capabilities item"));
        const body = { id, capabilities };
        if (options.networkPolicyRef !== undefined && options.networkPolicyRef.trim().length > 0) {
            body.network_policy_ref = assertValidCapabilityId(options.networkPolicyRef.trim(), "networkPolicyRef");
        }
        const { data: payload, headers, status } = await this.requestWithMeta("POST", "/composable/workspaces", body, undefined, "manual");
        const ws = unwrapEnvelope(payload, status);
        if (!ws || typeof ws !== "object" || Array.isArray(ws)) {
            throw new Error("sandbox returned invalid workspace payload");
        }
        const typed = ws;
        const etag = headers.get("etag") ?? undefined;
        return etag !== undefined ? { ...typed, etag } : typed;
    }
    async listWorkspaces() {
        const { data: payload, status } = await this.requestWithMeta("GET", "/composable/workspaces", undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!Array.isArray(data)) {
            throw new Error("sandbox returned invalid workspaces payload");
        }
        return data;
    }
    async inspectWorkspace(workspaceId) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const { data: payload, headers, status } = await this.requestWithMeta("GET", `/composable/workspaces/${encodeURIComponent(id)}`, undefined, undefined, "manual");
        const ws = unwrapEnvelope(payload, status);
        if (!ws || typeof ws !== "object" || Array.isArray(ws)) {
            throw new Error("sandbox returned invalid workspace payload");
        }
        const typed = ws;
        const etag = headers.get("etag") ?? undefined;
        return etag !== undefined ? { ...typed, etag } : typed;
    }
    async attachSlot(workspaceId, options) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const capability = assertValidCapabilityId(options.capability, "capability");
        const accessMode = validateAccessMode(options.accessMode);
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        const body = { capability };
        if (accessMode !== undefined) {
            body.access_mode = accessMode;
        }
        if (expectedGeneration !== undefined) {
            body.expected_generation = expectedGeneration;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(id)}/slots`, body, headers, "manual");
        const slot = unwrapEnvelope(payload, status);
        if (!slot || typeof slot !== "object" || Array.isArray(slot)) {
            throw new Error("sandbox returned invalid slot payload");
        }
        const typed = slot;
        if (accessMode !== undefined && typed.access_mode !== accessMode) {
            throw new Error(`sandbox slot access_mode mismatch: requested ${accessMode}, got ${String(typed.access_mode)}`);
        }
        return typed;
    }
    async ensureCapability(workspaceId, capability, options = {}) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const cap = assertValidCapabilityId(capability, "capability");
        const accessMode = validateAccessMode(options.accessMode);
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        const body = {};
        if (accessMode !== undefined) {
            body.access_mode = accessMode;
        }
        if (expectedGeneration !== undefined) {
            body.expected_generation = expectedGeneration;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, headers: respHeaders, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(id)}/capabilities/${encodeURIComponent(cap)}/ensure`, Object.keys(body).length > 0 ? body : undefined, headers, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid ensure capability payload");
        }
        const typed = data;
        if (accessMode !== undefined && typed.slot?.access_mode !== accessMode) {
            throw new Error(`sandbox slot access_mode mismatch: requested ${accessMode}, got ${String(typed.slot?.access_mode)}`);
        }
        const etag = respHeaders.get("etag") ?? undefined;
        return etag !== undefined ? { ...typed, etag } : typed;
    }
    async execInWorkspace(workspaceId, options) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        const body = { command: options.command };
        if (options.capability !== undefined) {
            body.capability = assertValidCapabilityId(options.capability, "capability");
        }
        if (options.cwd) {
            body.cwd = options.cwd;
        }
        if (options.env) {
            body.env = options.env;
        }
        let effectiveTimeoutMs = Math.max(this.timeoutMs, 45_000);
        if (options.timeout_seconds !== undefined) {
            if (typeof options.timeout_seconds !== "number" || !Number.isFinite(options.timeout_seconds)) {
                throw new Error("timeout_seconds must be a finite number");
            }
            const clamped = Math.max(1, Math.min(Math.trunc(options.timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS));
            body.timeout_seconds = clamped;
            effectiveTimeoutMs = Math.max(this.timeoutMs, (clamped + 15) * 1000);
        }
        if (expectedGeneration !== undefined) {
            body.expected_generation = expectedGeneration;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, headers: respHeaders, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(id)}/exec`, body, headers, "manual", effectiveTimeoutMs);
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid workspace exec payload");
        }
        const typed = data;
        const etag = respHeaders.get("etag") ?? undefined;
        return etag !== undefined ? { ...typed, etag } : typed;
    }
    async createWorkspaceCodeContext(workspaceId, options = {}) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        const body = {
            language: options.language ?? "python",
        };
        if (options.capability !== undefined) {
            body.capability = assertValidCapabilityId(options.capability, "capability");
        }
        if (options.cwd) {
            body.cwd = options.cwd;
        }
        if (options.env) {
            body.env = options.env;
        }
        if (expectedGeneration !== undefined) {
            body.expected_generation = expectedGeneration;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, headers: respHeaders, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(id)}/code/contexts`, body, headers, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid workspace code context payload");
        }
        const typed = data;
        const etag = respHeaders.get("etag") ?? undefined;
        return etag !== undefined ? { ...typed, etag } : typed;
    }
    async listWorkspaceCodeContexts(workspaceId) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const { data: payload, status } = await this.requestWithMeta("GET", `/composable/workspaces/${encodeURIComponent(id)}/code/contexts`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!Array.isArray(data)) {
            throw new Error("sandbox returned invalid workspace code contexts payload");
        }
        return data;
    }
    async executeWorkspaceCode(workspaceId, contextId, code, options = {}) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const cid = assertSafePathSegment(contextId, "contextId");
        const body = { code };
        let effectiveTimeoutMs = Math.max(this.timeoutMs, 45_000);
        if (options.timeoutSeconds !== undefined) {
            if (typeof options.timeoutSeconds !== "number" || !Number.isFinite(options.timeoutSeconds)) {
                throw new Error("timeoutSeconds must be a finite number");
            }
            const clamped = Math.max(1, Math.min(Math.trunc(options.timeoutSeconds), MAX_EXEC_TIMEOUT_SECONDS));
            body.timeout_seconds = clamped;
            effectiveTimeoutMs = Math.max(this.timeoutMs, (clamped + 15) * 1000);
        }
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(id)}/code/contexts/${encodeURIComponent(cid)}/execute`, body, undefined, "manual", effectiveTimeoutMs);
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid workspace code execution payload");
        }
        return data;
    }
    async resetWorkspaceCodeContext(workspaceId, contextId) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const cid = assertSafePathSegment(contextId, "contextId");
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(id)}/code/contexts/${encodeURIComponent(cid)}/reset`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid workspace code context payload");
        }
        return data;
    }
    async deleteWorkspaceCodeContext(workspaceId, contextId) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const cid = assertSafePathSegment(contextId, "contextId");
        const { data: payload, status } = await this.requestWithMeta("DELETE", `/composable/workspaces/${encodeURIComponent(id)}/code/contexts/${encodeURIComponent(cid)}`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid workspace code context delete payload");
        }
        return data;
    }
    async detachSlot(workspaceId, capability, options = {}) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const cap = assertValidCapabilityId(capability, "capability");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        let path = `/composable/workspaces/${encodeURIComponent(id)}/slots/${encodeURIComponent(cap)}`;
        if (expectedGeneration !== undefined) {
            path += `?expected_generation=${encodeURIComponent(String(expectedGeneration))}`;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, status } = await this.requestWithMeta("DELETE", path, undefined, headers, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid detach confirmation payload");
        }
        const obj = data;
        if (obj.workspace_id !== id || obj.capability !== cap) {
            throw new Error(`sandbox detach confirmation mismatch: expected (${id}, ${cap}), got (${String(obj.workspace_id)}, ${String(obj.capability)})`);
        }
        return { workspace_id: id, capability: cap };
    }
    async destroyWorkspace(workspaceId, options = {}) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        let path = `/composable/workspaces/${encodeURIComponent(id)}`;
        if (expectedGeneration !== undefined) {
            path += `?expected_generation=${encodeURIComponent(String(expectedGeneration))}`;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, status } = await this.requestWithMeta("DELETE", path, undefined, headers, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid destroy confirmation payload");
        }
        const obj = data;
        if (obj.id !== id) {
            throw new Error(`sandbox destroy confirmation mismatch for ${id}`);
        }
        return { id };
    }
    async issueSlotGrant(workspaceId, capability, options = {}) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const cap = assertValidCapabilityId(capability, "capability");
        const accessMode = validateAccessMode(options.accessMode);
        const bodyObj = {};
        if (accessMode !== undefined) {
            bodyObj.access_mode = accessMode;
        }
        if (options.autoAttach) {
            bodyObj.auto_attach = true;
        }
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        if (expectedGeneration !== undefined) {
            bodyObj.expected_generation = expectedGeneration;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const body = Object.keys(bodyObj).length > 0 ? bodyObj : undefined;
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(id)}/slots/${encodeURIComponent(cap)}/grants`, body, headers, "manual");
        const grant = unwrapEnvelope(payload, status);
        if (!grant || typeof grant !== "object" || Array.isArray(grant)) {
            throw new Error("sandbox returned invalid grant payload");
        }
        const typed = grant;
        if (accessMode !== undefined && typed.access_mode !== accessMode) {
            let revokeNote = "";
            if (typeof typed.grant_id === "string" && typed.grant_id.length > 0) {
                try {
                    const rev = await this.revokeGrant(typed.grant_id);
                    if (!rev.revoked) {
                        revokeNote = `; compensating revoke of grant_id=${typed.grant_id} returned revoked=false`;
                    }
                }
                catch (err) {
                    const detail = err instanceof Error ? err.message : String(err);
                    revokeNote = `; compensating revoke of grant_id=${typed.grant_id} failed: ${detail}`;
                }
            }
            throw new Error(`sandbox grant access_mode mismatch: requested ${accessMode}, got ${String(typed.access_mode)}${revokeNote}`);
        }
        return typed;
    }
    async revokeGrant(grantId) {
        const id = assertSafePathSegment(grantId, "grantId");
        const { data: payload, status } = await this.requestWithMeta("DELETE", `/composable/grants/${encodeURIComponent(id)}`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid revoke confirmation payload");
        }
        const obj = data;
        if (obj.grant_id !== id || !("revoked" in obj)) {
            throw new Error(`sandbox revoke confirmation invalid for ${id}`);
        }
        const rawRevoked = obj.revoked;
        let revoked;
        if (typeof rawRevoked === "boolean") {
            revoked = rawRevoked;
        }
        else if (typeof rawRevoked === "string" && (rawRevoked.toLowerCase() === "true" || rawRevoked.toLowerCase() === "false")) {
            revoked = rawRevoked.toLowerCase() === "true";
        }
        else {
            throw new Error(`sandbox revoke confirmation returned invalid revoked flag: ${String(rawRevoked)}`);
        }
        return { grant_id: id, revoked };
    }
    async createSnapshot(workspaceId, options = {}) {
        const id = assertSafePathSegment(workspaceId, "workspaceId");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        const body = {};
        if (options.name !== undefined) {
            body.name = options.name;
        }
        if (options.description !== undefined) {
            body.description = options.description;
        }
        if (expectedGeneration !== undefined) {
            body.expected_generation = expectedGeneration;
        }
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(id)}/snapshots`, Object.keys(body).length > 0 ? body : undefined, headers, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid snapshot payload");
        }
        return data;
    }
    async listSnapshots(workspaceId) {
        const path = workspaceId !== undefined
            ? `/composable/workspaces/${encodeURIComponent(assertSafePathSegment(workspaceId, "workspaceId"))}/snapshots`
            : "/composable/snapshots";
        const { data: payload, status } = await this.requestWithMeta("GET", path, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!Array.isArray(data)) {
            throw new Error("sandbox returned invalid snapshots payload");
        }
        return data;
    }
    async restoreSnapshot(workspaceId, snapshotId, options = {}) {
        const wsId = assertSafePathSegment(workspaceId, "workspaceId");
        const snapId = assertSafePathSegment(snapshotId, "snapshotId");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        const body = expectedGeneration !== undefined ? { expected_generation: expectedGeneration } : undefined;
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(wsId)}/snapshots/${encodeURIComponent(snapId)}/restore`, body, headers, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid snapshot restore payload");
        }
        return data;
    }
    async deleteSnapshot(snapshotId) {
        const snapId = assertSafePathSegment(snapshotId, "snapshotId");
        const { data: payload, status } = await this.requestWithMeta("DELETE", `/composable/snapshots/${encodeURIComponent(snapId)}`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid snapshot delete payload");
        }
        const obj = data;
        if (obj.snapshot_id !== snapId || typeof obj.deleted !== "boolean") {
            throw new Error(`sandbox snapshot delete confirmation invalid for ${snapId}`);
        }
        return { snapshot_id: snapId, deleted: obj.deleted };
    }
    async captureSlotFrame(workspaceId, slot, options = {}) {
        const wsId = assertSafePathSegment(workspaceId, "workspaceId");
        const slotCap = assertValidCapabilityId(slot, "slot");
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        const expectedSlotGeneration = validatePositiveGeneration(options.expectedSlotGeneration, "expectedSlotGeneration");
        const ifMatch = formatIfMatch(options.ifMatch);
        const params = new URLSearchParams();
        if (expectedGeneration !== undefined) {
            params.set("expected_generation", String(expectedGeneration));
        }
        if (expectedSlotGeneration !== undefined) {
            params.set("expected_slot_generation", String(expectedSlotGeneration));
        }
        if (options.maxWidth !== undefined) {
            if (!Number.isInteger(options.maxWidth) || options.maxWidth < 64 || options.maxWidth > 1920) {
                throw new Error("maxWidth must be an integer between 64 and 1920");
            }
            params.set("max_width", String(options.maxWidth));
        }
        if (options.format !== undefined) {
            if (options.format !== "png" && options.format !== "webp") {
                throw new Error(`format must be "png" or "webp", got ${String(options.format)}`);
            }
            params.set("format", options.format);
        }
        if (options.surface !== undefined) {
            if (options.surface !== "auto" &&
                options.surface !== "desktop_display" &&
                options.surface !== "browser_page") {
                throw new Error(`unsupported surface ${String(options.surface)}`);
            }
            params.set("surface", options.surface);
        }
        if (options.targetId !== undefined) {
            const tid = assertSafePathSegment(options.targetId, "targetId");
            if (tid.length > 128) {
                throw new Error("targetId must be at most 128 characters");
            }
            params.set("target_id", tid);
        }
        const query = params.toString();
        const path = `/composable/workspaces/${encodeURIComponent(wsId)}/slots/${encodeURIComponent(slotCap)}/frame${query ? `?${query}` : ""}`;
        const headers = {
            Accept: options.format === "webp" ? "image/webp" : "image/png",
        };
        if (this.apiToken) {
            headers.Authorization = `Bearer ${this.apiToken}`;
        }
        if (ifMatch !== undefined) {
            headers["If-Match"] = ifMatch;
        }
        if (options.ifNoneMatch && options.ifNoneMatch.trim().length > 0) {
            headers["If-None-Match"] = options.ifNoneMatch.trim();
        }
        const effectiveTimeoutMs = options.timeoutMs ?? this.timeoutMs;
        const signal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
            ? AbortSignal.timeout(effectiveTimeoutMs)
            : undefined;
        const resp = await this.fetchFn(`${this.endpoint}${path}`, {
            method: "GET",
            headers,
            redirect: "manual",
            signal,
        });
        if (resp.status !== 200 && resp.status !== 304) {
            const text = await resp.text();
            let parsed = text || null;
            if (text) {
                try {
                    parsed = JSON.parse(text);
                }
                catch {
                    parsed = text;
                }
            }
            throw new SandboxError(resp.status, text || resp.statusText, parsed);
        }
        const maxFrameBytes = 2 * 1024 * 1024;
        const data = resp.status === 304 ? new Uint8Array(0) : new Uint8Array(await resp.arrayBuffer());
        if (data.byteLength > maxFrameBytes) {
            throw new SandboxError(resp.status, "captured frame exceeds 2 MiB client ceiling");
        }
        const rawCT = (resp.headers.get("content-type") ?? "").split(";", 1)[0].trim().toLowerCase();
        const resolvedFormat = rawCT === "image/webp" ? "webp" : rawCT === "image/png" ? "png" : options.format ?? "png";
        return {
            data,
            contentType: rawCT || `image/${resolvedFormat}`,
            format: resolvedFormat,
            generation: Number(resp.headers.get("x-sandbox-generation") ?? "0") || 0,
            slotGeneration: Number(resp.headers.get("x-sandbox-slot-generation") ?? "0") || 0,
            frameSeq: Number(resp.headers.get("x-sandbox-frame-seq") ?? "0") || 0,
            capturedAt: resp.headers.get("x-sandbox-captured-at") ?? "",
            etag: resp.headers.get("etag") ?? undefined,
            notModified: resp.status === 304,
            surface: resp.headers.get("x-sandbox-frame-surface") ?? undefined,
            width: Number(resp.headers.get("x-sandbox-frame-width") ?? "0") || 0,
            height: Number(resp.headers.get("x-sandbox-frame-height") ?? "0") || 0,
            targetId: resp.headers.get("x-sandbox-target-id") ?? undefined,
        };
    }
    async issueComposableConnection(workspaceId, slot, options) {
        const wsId = assertSafePathSegment(workspaceId, "workspaceId");
        const slotCap = assertValidCapabilityId(slot, "slot");
        const protocol = options.protocolProfile;
        if (protocol !== "product-rfb.v1" &&
            protocol !== "product-terminal.v1" &&
            protocol !== "product-browser-live.v1" &&
            protocol !== "product-desktop.v1") {
            throw new Error(`unsupported protocolProfile ${String(protocol)}`);
        }
        const accessMode = options.accessMode ?? "view";
        if (accessMode !== "view" && accessMode !== "control") {
            throw new Error(`accessMode must be "view" or "control", got ${String(accessMode)}`);
        }
        const body = {
            access_mode: accessMode,
            protocol_profile: protocol,
        };
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        if (expectedGeneration !== undefined) {
            body.expected_generation = expectedGeneration;
        }
        const expectedSlotGeneration = validatePositiveGeneration(options.expectedSlotGeneration, "expectedSlotGeneration");
        if (expectedSlotGeneration !== undefined) {
            body.expected_slot_generation = expectedSlotGeneration;
        }
        if (options.expiresInSeconds !== undefined) {
            if (!Number.isInteger(options.expiresInSeconds) || options.expiresInSeconds < 10 || options.expiresInSeconds > 300) {
                throw new Error("expiresInSeconds must be an integer between 10 and 300");
            }
            body.expires_in_seconds = options.expiresInSeconds;
        }
        if (options.controlLeaseId !== undefined && options.controlLeaseId.trim().length > 0) {
            body.control_lease_id = assertSafePathSegment(options.controlLeaseId.trim(), "controlLeaseId");
        }
        if (options.controlLeaseTTLSeconds !== undefined) {
            if (!Number.isInteger(options.controlLeaseTTLSeconds) ||
                options.controlLeaseTTLSeconds < 5 ||
                options.controlLeaseTTLSeconds > 120) {
                throw new Error("controlLeaseTTLSeconds must be an integer between 5 and 120");
            }
            body.control_lease_ttl_seconds = options.controlLeaseTTLSeconds;
        }
        if (options.takeover) {
            body.takeover = true;
        }
        const ifMatch = formatIfMatch(options.ifMatch);
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(wsId)}/slots/${encodeURIComponent(slotCap)}/connections`, body, headers, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid live connection payload");
        }
        return data;
    }
    async setComposableConnectionMode(connectionId, options) {
        const cid = assertSafePathSegment(connectionId, "connectionId");
        const accessMode = options.accessMode;
        if (accessMode !== "view" && accessMode !== "control") {
            throw new Error(`accessMode must be "view" or "control", got ${String(accessMode)}`);
        }
        const body = { access_mode: accessMode };
        if (options.controlLeaseId !== undefined && options.controlLeaseId.trim().length > 0) {
            body.control_lease_id = assertSafePathSegment(options.controlLeaseId.trim(), "controlLeaseId");
        }
        if (options.controlLeaseTTLSeconds !== undefined) {
            if (!Number.isInteger(options.controlLeaseTTLSeconds) ||
                options.controlLeaseTTLSeconds < 5 ||
                options.controlLeaseTTLSeconds > 120) {
                throw new Error("controlLeaseTTLSeconds must be an integer between 5 and 120");
            }
            body.control_lease_ttl_seconds = options.controlLeaseTTLSeconds;
        }
        if (options.takeover) {
            body.takeover = true;
        }
        if (options.releaseLease) {
            body.release_lease = true;
        }
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/connections/${encodeURIComponent(cid)}/mode`, body, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid live connection mode payload");
        }
        return data;
    }
    async revokeComposableConnection(connectionId) {
        const cid = assertSafePathSegment(connectionId, "connectionId");
        const { data: payload, status } = await this.requestWithMeta("DELETE", `/composable/connections/${encodeURIComponent(cid)}`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid live connection revoke payload");
        }
        const obj = data;
        return {
            connection_id: typeof obj.connection_id === "string" ? obj.connection_id : cid,
            revoked: typeof obj.revoked === "boolean" ? obj.revoked : true,
        };
    }
    async acquireComposableControlLease(workspaceId, slot, options = {}) {
        const wsId = assertSafePathSegment(workspaceId, "workspaceId");
        const slotCap = assertValidCapabilityId(slot, "slot");
        const body = {};
        const expectedGeneration = validatePositiveGeneration(options.expectedGeneration, "expectedGeneration");
        if (expectedGeneration !== undefined) {
            body.expected_generation = expectedGeneration;
        }
        const expectedSlotGeneration = validatePositiveGeneration(options.expectedSlotGeneration, "expectedSlotGeneration");
        if (expectedSlotGeneration !== undefined) {
            body.expected_slot_generation = expectedSlotGeneration;
        }
        if (options.ttlSeconds !== undefined) {
            if (!Number.isInteger(options.ttlSeconds) || options.ttlSeconds < 5 || options.ttlSeconds > 120) {
                throw new Error("ttlSeconds must be an integer between 5 and 120");
            }
            body.ttl_seconds = options.ttlSeconds;
        }
        if (options.force) {
            body.force = true;
        }
        const ifMatch = formatIfMatch(options.ifMatch);
        const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(wsId)}/slots/${encodeURIComponent(slotCap)}/control-leases`, body, headers, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid control lease payload");
        }
        return data;
    }
    async renewComposableControlLease(controlLeaseId, ttlSeconds) {
        const lid = assertSafePathSegment(controlLeaseId, "controlLeaseId");
        const body = {};
        if (ttlSeconds !== undefined) {
            if (!Number.isInteger(ttlSeconds) || ttlSeconds < 5 || ttlSeconds > 120) {
                throw new Error("ttlSeconds must be an integer between 5 and 120");
            }
            body.ttl_seconds = ttlSeconds;
        }
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/control-leases/${encodeURIComponent(lid)}/renew`, body, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid control lease renew payload");
        }
        return data;
    }
    async releaseComposableControlLease(controlLeaseId) {
        const lid = assertSafePathSegment(controlLeaseId, "controlLeaseId");
        const { data: payload, status } = await this.requestWithMeta("DELETE", `/composable/control-leases/${encodeURIComponent(lid)}`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid control lease release payload");
        }
        const obj = data;
        return {
            control_lease_id: typeof obj.control_lease_id === "string" ? obj.control_lease_id : lid,
            released: typeof obj.released === "boolean" ? obj.released : true,
        };
    }
    async startSlotRecording(workspaceId, slot, options = {}) {
        const wsId = assertSafePathSegment(workspaceId, "workspaceId");
        const slotCap = assertValidCapabilityId(slot, "slot");
        const body = {};
        if (options.profile !== undefined)
            body.profile = options.profile;
        if (options.surface !== undefined)
            body.surface = options.surface;
        if (options.width !== undefined)
            body.width = options.width;
        if (options.height !== undefined)
            body.height = options.height;
        if (options.fps !== undefined)
            body.fps = options.fps;
        if (options.bitrateKbps !== undefined)
            body.bitrate_kbps = options.bitrateKbps;
        if (options.keyframeIntervalSeconds !== undefined) {
            body.keyframe_interval_seconds = options.keyframeIntervalSeconds;
        }
        if (options.maxDurationSeconds !== undefined) {
            body.max_duration_seconds = options.maxDurationSeconds;
        }
        if (options.maxBytes !== undefined)
            body.max_bytes = options.maxBytes;
        if (options.retentionSeconds !== undefined)
            body.retention_seconds = options.retentionSeconds;
        const expWS = validatePositiveGeneration(options.expectedWorkspaceGeneration, "expectedWorkspaceGeneration");
        if (expWS !== undefined)
            body.expected_workspace_generation = expWS;
        const expSlot = validatePositiveGeneration(options.expectedSlotGeneration, "expectedSlotGeneration");
        if (expSlot !== undefined)
            body.expected_slot_generation = expSlot;
        const headers = {};
        if (options.idempotencyKey && options.idempotencyKey.trim().length > 0) {
            headers["Idempotency-Key"] = options.idempotencyKey.trim();
        }
        const ifMatch = formatIfMatch(options.ifMatch);
        if (ifMatch !== undefined)
            headers["If-Match"] = ifMatch;
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/workspaces/${encodeURIComponent(wsId)}/slots/${encodeURIComponent(slotCap)}/recordings`, body, Object.keys(headers).length > 0 ? headers : undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid recording payload");
        }
        return data;
    }
    async getRecording(recordingId) {
        const rid = assertSafePathSegment(recordingId, "recordingId");
        const { data: payload, status } = await this.requestWithMeta("GET", `/composable/recordings/${encodeURIComponent(rid)}`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid recording payload");
        }
        return data;
    }
    async listWorkspaceRecordings(workspaceId, options = {}) {
        const wsId = assertSafePathSegment(workspaceId, "workspaceId");
        const params = new URLSearchParams();
        if (options.limit !== undefined) {
            if (!Number.isInteger(options.limit) || options.limit < 1 || options.limit > 100) {
                throw new Error("limit must be an integer between 1 and 100");
            }
            params.set("limit", String(options.limit));
        }
        if (options.cursor !== undefined && options.cursor.length > 0) {
            params.set("cursor", options.cursor);
        }
        const qs = params.toString();
        const { data: payload, status } = await this.requestWithMeta("GET", `/composable/workspaces/${encodeURIComponent(wsId)}/recordings${qs ? `?${qs}` : ""}`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid recording list payload");
        }
        return data;
    }
    async sampleRecordingClock(recordingId) {
        const rid = assertSafePathSegment(recordingId, "recordingId");
        const { data: payload, status } = await this.requestWithMeta("GET", `/composable/recordings/${encodeURIComponent(rid)}/clock`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid recording clock payload");
        }
        return data;
    }
    async finalizeRecording(recordingId) {
        const rid = assertSafePathSegment(recordingId, "recordingId");
        const { data: payload, status } = await this.requestWithMeta("POST", `/composable/recordings/${encodeURIComponent(rid)}/finalize`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid recording finalize payload");
        }
        return data;
    }
    async fetchRecordingVideo(recordingId, options = {}) {
        const rid = assertSafePathSegment(recordingId, "recordingId");
        const method = options.method ?? "GET";
        if (method !== "GET" && method !== "HEAD") {
            throw new Error(`unsupported recording video method ${String(method)} (want GET or HEAD)`);
        }
        const headers = {};
        if (this.apiToken) {
            headers.Authorization = `Bearer ${this.apiToken}`;
        }
        if (options.range) {
            headers.Range = options.range;
        }
        if (options.ifRange) {
            headers["If-Range"] = options.ifRange;
        }
        const effectiveTimeoutMs = options.timeoutMs ?? this.timeoutMs;
        const signal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
            ? AbortSignal.timeout(effectiveTimeoutMs)
            : undefined;
        const resp = await this.fetchFn(`${this.endpoint}/composable/recordings/${encodeURIComponent(rid)}/video`, {
            method,
            headers,
            redirect: "manual",
            signal,
        });
        if (resp.status !== 200 && resp.status !== 206) {
            let text = "";
            if (resp.body && typeof resp.body.getReader === "function") {
                const reader = resp.body.getReader();
                const chunks = [];
                let total = 0;
                try {
                    while (total < 65536) {
                        const { done, value } = await reader.read();
                        if (done || !value)
                            break;
                        const slice = value.subarray(0, 65536 - total);
                        chunks.push(slice);
                        total += slice.byteLength;
                        if (total >= 65536) {
                            await reader.cancel();
                            break;
                        }
                    }
                }
                finally {
                    reader.releaseLock();
                }
                const merged = new Uint8Array(total);
                let offset = 0;
                for (const ch of chunks) {
                    merged.set(ch, offset);
                    offset += ch.byteLength;
                }
                text = new TextDecoder().decode(merged);
            }
            else {
                text = (await resp.text()).slice(0, 65536);
            }
            let parsed = text || null;
            if (text) {
                try {
                    parsed = JSON.parse(text);
                }
                catch {
                    parsed = text;
                }
            }
            throw new SandboxError(resp.status, text || resp.statusText, parsed);
        }
        return {
            status: resp.status,
            contentType: resp.headers.get("content-type") ?? "video/webm",
            contentLength: Number(resp.headers.get("content-length") ?? "0") || 0,
            etag: resp.headers.get("etag") ?? undefined,
            contentRange: resp.headers.get("content-range") ?? undefined,
            acceptRanges: resp.headers.get("accept-ranges") ?? undefined,
            response: resp,
        };
    }
    async deleteRecording(recordingId) {
        const rid = assertSafePathSegment(recordingId, "recordingId");
        const { data: payload, status } = await this.requestWithMeta("DELETE", `/composable/recordings/${encodeURIComponent(rid)}`, undefined, undefined, "manual");
        const data = unwrapEnvelope(payload, status);
        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("sandbox returned invalid recording delete payload");
        }
        const obj = data;
        if (obj.deleted !== true || obj.state !== "deleted" || obj.recording_id !== rid) {
            throw new Error("sandbox returned invalid recording delete confirmation");
        }
        return {
            recording_id: rid,
            state: "deleted",
            deleted: true,
        };
    }
}
