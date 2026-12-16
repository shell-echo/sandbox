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

export class SandboxError extends Error {
  readonly status: number;
  readonly payload: unknown;

  constructor(status: number, message: string, payload?: unknown) {
    super(`sandbox HTTP ${status}: ${message}`);
    this.name = "SandboxError";
    this.status = status;
    this.payload = payload;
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

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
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
    return parsed as T;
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
}
