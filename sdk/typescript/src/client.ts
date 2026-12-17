export interface ClientOptions {
  endpoint?: string;
  apiToken?: string;
  fetchImpl?: typeof fetch;
}

export interface CreateInstanceSpec {
  name?: string;
  workload?: string;
  workspace_volume?: string;
  [key: string]: unknown;
}

export interface ExecCommandOptions {
  command: string;
  cwd?: string;
  env?: Record<string, string>;
  timeout_seconds?: number;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  exit_code: number;
}

export interface ComposableCapability {
  id: string;
  adapter: string;
  description?: string;
  workspace_mount_mode: string;
  web_accessible: boolean;
  composite_provides?: string[];
}

export interface ComposableSlot {
  capability: string;
  slot_id: string;
  state: string;
  web_accessible: boolean;
  created_at: string;
}

export interface ComposableWorkspace {
  id: string;
  generation: number;
  state: string;
  slots: ComposableSlot[];
  created_at: string;
  updated_at: string;
  etag?: string;
}

export interface ComposableGrant {
  grant_id: string;
  grant_token: string;
  origin: string;
  redeem_url: string;
  expires_at: string;
}

export interface ComposableSlotDetachResult {
  workspace_id: string;
  capability: string;
}

export interface ComposableWorkspaceDeleteResult {
  id: string;
}

export interface ComposableGrantRevokeResult {
  grant_id: string;
  revoked: boolean;
}

export interface CreateComposableWorkspaceOptions {
  id: string;
  capabilities: string[];
}

export interface ComposableGenerationPrecondition {
  expectedGeneration?: number;
  ifMatch?: string | number;
}

export interface AttachComposableSlotOptions extends ComposableGenerationPrecondition {
  capability: string;
}

function unwrapEnvelope<T>(payload: unknown): T {
  if (payload && typeof payload === "object" && "data" in payload) {
    const obj = payload as Record<string, unknown>;
    if (typeof obj.success === "boolean") {
      return obj.data as T;
    }
    const keys = Object.keys(obj);
    const envelopeKeys = new Set(["code", "message", "success", "data", "time", "latency"]);
    if (keys.every((k) => envelopeKeys.has(k))) {
      return obj.data as T;
    }
  }
  return payload as T;
}

function assertNonEmptyString(value: string, fieldName: string): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value;
}

function validatePositiveGeneration(value: number | undefined, fieldName: string): number | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${fieldName} must be a positive safe integer`);
  }
  return value;
}

function formatIfMatch(value: string | number | undefined): string | undefined {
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
  readonly status: number;
  readonly payload: unknown;

  constructor(status: number, message: string, payload?: unknown) {
    super(`sandbox HTTP ${status}: ${message}`);
    this.name = "SandboxError";
    this.status = status;
    this.payload = payload;
  }

  get code(): string | undefined {
    if (this.payload && typeof this.payload === "object" && "code" in this.payload) {
      const val = (this.payload as Record<string, unknown>).code;
      if (typeof val === "string" && val) {
        return val;
      }
    }
    return undefined;
  }
}

export class SandboxClient {
  private readonly endpoint: string;
  private readonly apiToken?: string;
  private readonly fetchFn: typeof fetch;

  constructor(options: ClientOptions = {}) {
    const raw = (options.endpoint ?? "http://127.0.0.1:8080").trim().replace(/\/+$/, "");
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Invalid sandbox endpoint: ${raw}`);
    }
    this.endpoint = raw;
    this.apiToken = options.apiToken?.trim() || undefined;
    this.fetchFn = options.fetchImpl ?? fetch;
  }

  private async requestWithMeta<T>(
    method: string,
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>
  ): Promise<{ data: T; headers: Headers }> {
    const headers: Record<string, string> = { Accept: "application/json" };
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
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (!resp.ok) {
      throw new SandboxError(resp.status, text || resp.statusText, parsed);
    }
    return { data: parsed as T, headers: resp.headers };
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>
  ): Promise<T> {
    const res = await this.requestWithMeta<T>(method, path, body, extraHeaders);
    return res.data;
  }

  health<T = unknown>(): Promise<T> {
    return this.request<T>("GET", "/health");
  }

  createInstance<T = unknown>(spec: CreateInstanceSpec = {}): Promise<T> {
    return this.request<T>("POST", "/instances", spec);
  }

  listInstances<T = unknown>(): Promise<T> {
    return this.request<T>("GET", "/instances");
  }

  inspectInstance<T = unknown>(id: string): Promise<T> {
    return this.request<T>("GET", `/instances/${encodeURIComponent(id)}`);
  }

  startInstance<T = unknown>(id: string): Promise<T> {
    return this.request<T>("POST", `/instances/${encodeURIComponent(id)}/start`);
  }

  stopInstance<T = unknown>(id: string): Promise<T> {
    return this.request<T>("POST", `/instances/${encodeURIComponent(id)}/stop`);
  }

  execCommand<T = { success: boolean; data: ExecResult }>(
    id: string,
    options: ExecCommandOptions
  ): Promise<T> {
    return this.request<T>("POST", `/instances/${encodeURIComponent(id)}/exec`, options);
  }

  removeInstance<T = unknown>(id: string): Promise<T> {
    return this.request<T>("DELETE", `/instances/${encodeURIComponent(id)}`);
  }

  // ---------------------------------------------------------------------------
  // Local Composable Capabilities (/composable/*)
  // ---------------------------------------------------------------------------

  async listCapabilities(): Promise<ComposableCapability[]> {
    const payload = await this.request<unknown>("GET", "/composable/capabilities");
    const data = unwrapEnvelope<unknown>(payload);
    return Array.isArray(data) ? (data as ComposableCapability[]) : [];
  }

  async createWorkspace(options: CreateComposableWorkspaceOptions): Promise<ComposableWorkspace> {
    const id = assertNonEmptyString(options.id, "id");
    const { data: payload, headers } = await this.requestWithMeta<unknown>(
      "POST",
      "/composable/workspaces",
      { id, capabilities: [...options.capabilities] }
    );
    const ws = unwrapEnvelope<ComposableWorkspace>(payload);
    const etag = headers.get("etag") ?? undefined;
    return etag !== undefined ? { ...ws, etag } : ws;
  }

  async listWorkspaces(): Promise<ComposableWorkspace[]> {
    const payload = await this.request<unknown>("GET", "/composable/workspaces");
    const data = unwrapEnvelope<unknown>(payload);
    return Array.isArray(data) ? (data as ComposableWorkspace[]) : [];
  }

  async inspectWorkspace(workspaceId: string): Promise<ComposableWorkspace> {
    const id = assertNonEmptyString(workspaceId, "workspaceId");
    const { data: payload, headers } = await this.requestWithMeta<unknown>(
      "GET",
      `/composable/workspaces/${encodeURIComponent(id)}`
    );
    const ws = unwrapEnvelope<ComposableWorkspace>(payload);
    const etag = headers.get("etag") ?? undefined;
    return etag !== undefined ? { ...ws, etag } : ws;
  }

  async attachSlot(
    workspaceId: string,
    options: AttachComposableSlotOptions
  ): Promise<ComposableSlot> {
    const id = assertNonEmptyString(workspaceId, "workspaceId");
    const capability = assertNonEmptyString(options.capability, "capability");
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);

    const body: Record<string, unknown> = { capability };
    if (expectedGeneration !== undefined) {
      body.expected_generation = expectedGeneration;
    }
    const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
    const payload = await this.request<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/slots`,
      body,
      headers
    );
    return unwrapEnvelope<ComposableSlot>(payload);
  }

  async detachSlot(
    workspaceId: string,
    capability: string,
    options: ComposableGenerationPrecondition = {}
  ): Promise<ComposableSlotDetachResult> {
    const id = assertNonEmptyString(workspaceId, "workspaceId");
    const cap = assertNonEmptyString(capability, "capability");
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);

    let path = `/composable/workspaces/${encodeURIComponent(id)}/slots/${encodeURIComponent(cap)}`;
    if (expectedGeneration !== undefined) {
      path += `?expected_generation=${encodeURIComponent(String(expectedGeneration))}`;
    }
    const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
    const payload = await this.request<unknown>("DELETE", path, undefined, headers);
    const data = unwrapEnvelope<Partial<ComposableSlotDetachResult> | null>(payload);
    return {
      workspace_id: data?.workspace_id ?? id,
      capability: data?.capability ?? cap,
    };
  }

  async destroyWorkspace(
    workspaceId: string,
    options: ComposableGenerationPrecondition = {}
  ): Promise<ComposableWorkspaceDeleteResult> {
    const id = assertNonEmptyString(workspaceId, "workspaceId");
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);

    let path = `/composable/workspaces/${encodeURIComponent(id)}`;
    if (expectedGeneration !== undefined) {
      path += `?expected_generation=${encodeURIComponent(String(expectedGeneration))}`;
    }
    const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
    const payload = await this.request<unknown>("DELETE", path, undefined, headers);
    const data = unwrapEnvelope<Partial<ComposableWorkspaceDeleteResult> | null>(payload);
    return { id: data?.id ?? id };
  }

  async issueSlotGrant(workspaceId: string, capability: string): Promise<ComposableGrant> {
    const id = assertNonEmptyString(workspaceId, "workspaceId");
    const cap = assertNonEmptyString(capability, "capability");
    const payload = await this.request<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/slots/${encodeURIComponent(cap)}/grants`
    );
    return unwrapEnvelope<ComposableGrant>(payload);
  }

  async revokeGrant(grantId: string): Promise<ComposableGrantRevokeResult> {
    const id = assertNonEmptyString(grantId, "grantId");
    const payload = await this.request<unknown>(
      "DELETE",
      `/composable/grants/${encodeURIComponent(id)}`
    );
    const data = unwrapEnvelope<{ grant_id?: string; revoked?: boolean | string } | null>(payload);
    const rawRevoked = data?.revoked;
    const revoked =
      rawRevoked === undefined
        ? true
        : rawRevoked === true || String(rawRevoked).toLowerCase() === "true";
    return {
      grant_id: data?.grant_id ?? id,
      revoked,
    };
  }
}
