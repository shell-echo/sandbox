export class SandboxError extends Error {
    status;
    payload;
    constructor(status, message, payload) {
        super(`sandbox HTTP ${status}: ${message}`);
        this.name = "SandboxError";
        this.status = status;
        this.payload = payload;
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
    async request(method, path, body) {
        const headers = { Accept: "application/json" };
        if (this.apiToken) {
            headers.Authorization = `Bearer ${this.apiToken}`;
        }
        if (body !== undefined) {
            headers["Content-Type"] = "application/json";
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
        return parsed;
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
}
