export interface ClientOptions {
  endpoint?: string;
  apiToken?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  allowInsecureHttp?: boolean;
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

export interface ExecJobOptions extends ExecCommandOptions {
  idle_timeout_seconds?: number;
}

export type ExecJobState =
  | "running"
  | "exited"
  | "timed_out"
  | "idle_timed_out"
  | "cancelled"
  | "failed";

export interface ExecOutputChunk {
  seq: number;
  stream: "stdout" | "stderr";
  data: string;
  time: string;
}

export interface ExecJobSnapshot {
  job_id: string;
  instance_id: string;
  state: ExecJobState;
  exit_code?: number;
  error?: string;
  truncated: boolean;
  output_bytes: number;
  next_seq: number;
  started_at: string;
  finished_at?: string;
  chunks?: ExecOutputChunk[];
}

export type ExecStreamEvent =
  | { event: "chunk"; id?: number; data: ExecOutputChunk }
  | { event: "done"; id?: number; data: ExecJobSnapshot };

export interface CodeContextSpec {
  language?: "python";
  cwd?: string;
  env?: Record<string, string>;
}

export interface CodeContextInfo {
  context_id: string;
  instance_id: string;
  language: string;
  runtime_version?: string;
  cwd?: string;
  execution_count: number;
  created_at: string;
  last_used_at: string;
}

export interface CodeExecuteOptions {
  timeoutSeconds?: number;
}

export interface CodeDisplayItem {
  mime_type: string;
  data: string;
  encoding?: string;
}

export interface CodeExecutionError {
  name: string;
  value: string;
  traceback: string;
}

export interface CodeExecutionResult {
  context_id: string;
  instance_id: string;
  execution_count: number;
  result?: string;
  stdout: string;
  stderr: string;
  truncated?: boolean;
  timed_out?: boolean;
  kernel_restarted?: boolean;
  display_data?: CodeDisplayItem[];
  error?: CodeExecutionError;
  duration_ms: number;
}

export interface CodeContextDeleteResult {
  context_id: string;
  deleted: boolean;
}

export type ComposableAccessMode = "view" | "control";

export type SlotFrameFormat = "png" | "webp";
export type SlotFrameSurface = "auto" | "desktop_display" | "browser_page";

export interface RecordingProfile {
  id: string;
  surfaces: string[];
  mime_type: string;
  codec: string;
  seekable: boolean;
  range_requests: boolean;
  max_width: number;
  max_height: number;
  max_fps: number;
  max_duration_seconds: number;
  max_bytes: number;
}

export interface ObservationFeatures {
  frame_capture: boolean;
  frame_formats?: SlotFrameFormat[];
  frame_surfaces?: Array<Exclude<SlotFrameSurface, "auto">>;
  terminal_stream: boolean;
  webrtc: boolean;
  rfb?: boolean;
  live_protocols?: LiveProtocolProfile[];
  human_control: boolean;
  recording: boolean;
  recording_profiles?: RecordingProfile[];
}

export interface RecordingMediaStart {
  clock_id: string;
  started_at?: string;
  first_pts_ms: number;
}

export interface RecordingProgress {
  media_time_ms: number;
  bytes_written: number;
  dropped_frames: number;
  frames_written?: number;
  segments_committed?: number;
}

export interface RecordingMediaInfo {
  mime_type: string;
  codec: string;
  width: number;
  height: number;
  duration_ms: number;
  size_bytes: number;
  seekable: boolean;
  keyframe_interval_ms: number;
}

export type ComposableRecordingState =
  | "starting"
  | "recording"
  | "finalizing"
  | "ready"
  | "deleting"
  | "deleted"
  | "failed";

export interface ComposableRecording {
  recording_id: string;
  workspace_id: string;
  workspace_generation: number;
  capability: string;
  slot_id: string;
  slot_generation: number;
  profile: string;
  surface: string;
  state: ComposableRecordingState;
  playable: boolean;
  complete: boolean;
  stop_reason?: string;
  media_start: RecordingMediaStart;
  progress: RecordingProgress;
  media?: RecordingMediaInfo;
  etag?: string;
  created_at: string;
  updated_at: string;
  finalized_at?: string;
  expires_at: string;
}

export interface ComposableRecordingList {
  recordings: ComposableRecording[];
  next_cursor?: string;
}

export interface ComposableRecordingClock {
  clock_id: string;
  media_time_ms: number;
  state: ComposableRecordingState;
  sampled_at: string;
}

export interface ComposableRecordingDeleteResult {
  recording_id: string;
  state: string;
  deleted: boolean;
}

export interface StartSlotRecordingOptions {
  idempotencyKey?: string;
  profile?: string;
  surface?: string;
  width?: number;
  height?: number;
  fps?: number;
  bitrateKbps?: number;
  keyframeIntervalSeconds?: number;
  maxDurationSeconds?: number;
  maxBytes?: number;
  retentionSeconds?: number;
  expectedWorkspaceGeneration?: number;
  expectedSlotGeneration?: number;
  ifMatch?: string | number;
}

export interface ListWorkspaceRecordingsOptions {
  limit?: number;
  cursor?: string;
}

export interface FetchRecordingVideoOptions {
  method?: "GET" | "HEAD";
  range?: string;
  ifRange?: string;
  timeoutMs?: number;
}

export interface ComposableRecordingVideoResponse {
  status: number;
  contentType: string;
  contentLength: number;
  etag?: string;
  contentRange?: string;
  acceptRanges?: string;
  response: Response;
}

export interface ComposableCapability {
  id: string;
  version?: string;
  category?: string;
  tags?: string[];
  source?: string;
  adapter: string;
  description?: string;
  workspace_mount_mode: string;
  supported_access_modes?: ComposableAccessMode[];
  default_access_mode?: ComposableAccessMode;
  web_accessible: boolean;
  composite_provides?: string[];
  observation_features?: ObservationFeatures;
}

export interface ComposableNetworkPolicy {
  ref: string;
  mode?: "allowlist" | "public_web";
  allowed_hosts: string[];
  denied_hosts?: string[];
  allowed_ports: number[];
  allow_redirects: boolean;
}

export interface ComposableSlot {
  capability: string;
  slot_id: string;
  slot_generation?: number;
  access_mode?: ComposableAccessMode;
  state: string;
  web_accessible: boolean;
  created_at: string;
}

export interface CaptureSlotFrameOptions extends ComposableGenerationPrecondition {
  expectedSlotGeneration?: number;
  maxWidth?: number;
  format?: SlotFrameFormat;
  surface?: SlotFrameSurface;
  targetId?: string;
  ifNoneMatch?: string;
  timeoutMs?: number;
}

export interface SlotFrameResult {
  data: Uint8Array;
  contentType: string;
  format: SlotFrameFormat;
  generation: number;
  slotGeneration: number;
  frameSeq: number;
  capturedAt: string;
  etag?: string;
  notModified: boolean;
  surface?: string;
  width: number;
  height: number;
  targetId?: string;
}

export interface ComposableWorkspace {
  id: string;
  generation: number;
  state: string;
  network_policy_ref?: string;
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
  access_mode?: ComposableAccessMode;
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

export interface ComposableSnapshot {
  snapshot_id: string;
  workspace_id: string;
  workspace_generation: number;
  name?: string;
  description?: string;
  sha256: string;
  archive_bytes: number;
  expanded_bytes: number;
  entry_count: number;
  created_at: string;
}

export interface CreateComposableSnapshotOptions extends ComposableGenerationPrecondition {
  name?: string;
  description?: string;
}

export interface ComposableSnapshotDeleteResult {
  snapshot_id: string;
  deleted: boolean;
}

export interface CreateComposableWorkspaceOptions {
  id: string;
  capabilities: string[];
  networkPolicyRef?: string;
}

export interface ComposableGenerationPrecondition {
  expectedGeneration?: number;
  ifMatch?: string | number;
}

export interface AttachComposableSlotOptions extends ComposableGenerationPrecondition {
  capability: string;
  accessMode?: ComposableAccessMode;
}

export type LiveProtocolProfile =
  | "product-rfb.v1"
  | "product-terminal.v1"
  | "product-browser-live.v1"
  | "product-desktop.v1";

export interface UpdateComposableConnectionModeOptions {
  accessMode: ComposableAccessMode;
  controlLeaseId?: string;
  controlLeaseTTLSeconds?: number;
  takeover?: boolean;
  releaseLease?: boolean;
}

export interface ComposableConnectionModeStatus {
  connection_id: string;
  workspace_id: string;
  workspace_generation: number;
  slot: string;
  slot_generation: number;
  protocol_profile: LiveProtocolProfile;
  access_mode: ComposableAccessMode;
  control_lease_id?: string;
  control_fence?: number;
  control_lease_expires_at?: string;
}

export interface IssueComposableConnectionOptions extends ComposableGenerationPrecondition {
  expectedSlotGeneration?: number;
  protocolProfile: LiveProtocolProfile;
  accessMode?: ComposableAccessMode;
  expiresInSeconds?: number;
  controlLeaseId?: string;
  controlLeaseTTLSeconds?: number;
  takeover?: boolean;
}

export interface ComposableLiveConnection {
  connection_id: string;
  workspace_id: string;
  workspace_generation: number;
  slot: string;
  slot_generation: number;
  protocol_profile: LiveProtocolProfile;
  access_mode: ComposableAccessMode;
  gateway_uri: string;
  connection_ticket: string;
  expires_at: string;
  control_lease_id?: string;
  control_fence?: number;
  control_lease_expires_at?: string;
}

export interface ComposableConnectionRevokeResult {
  connection_id: string;
  revoked: boolean;
}

export interface AcquireComposableControlLeaseOptions extends ComposableGenerationPrecondition {
  expectedSlotGeneration?: number;
  ttlSeconds?: number;
  force?: boolean;
}

export interface ComposableControlLease {
  control_lease_id: string;
  workspace_id: string;
  workspace_generation: number;
  slot: string;
  slot_generation: number;
  holder_subject: string;
  control_fence: number;
  acquired_at: string;
  expires_at: string;
}

export interface ComposableControlLeaseReleaseResult {
  control_lease_id: string;
  released: boolean;
}

export interface IssueComposableGrantOptions extends ComposableGenerationPrecondition {
  accessMode?: ComposableAccessMode;
  autoAttach?: boolean;
}

export interface EnsureComposableCapabilityOptions extends ComposableGenerationPrecondition {
  accessMode?: ComposableAccessMode;
}

export interface ComposableEnsureResult {
  workspace_id: string;
  workspace_generation: number;
  requested_capability: string;
  provided_by: string;
  reused: boolean;
  slot: ComposableSlot;
  etag?: string;
}

export interface WorkspaceExecOptions extends ExecCommandOptions, ComposableGenerationPrecondition {
  capability?: string;
}

export interface ComposableWorkspaceExecResult {
  workspace_id: string;
  workspace_generation: number;
  capability: string;
  provided_by: string;
  slot_id: string;
  auto_attached: boolean;
  result: ExecResult;
  etag?: string;
}

export interface CreateWorkspaceCodeContextOptions extends CodeContextSpec, ComposableGenerationPrecondition {
  capability?: string;
}

export interface WorkspaceCodeContextInfo {
  context_id: string;
  workspace_id: string;
  workspace_generation: number;
  capability: string;
  provided_by: string;
  slot_id: string;
  auto_attached?: boolean;
  language: string;
  runtime_version?: string;
  cwd?: string;
  execution_count: number;
  created_at: string;
  last_used_at: string;
  etag?: string;
}

export interface WorkspaceCodeExecutionResult {
  context_id: string;
  workspace_id: string;
  capability: string;
  provided_by: string;
  slot_id: string;
  execution_count: number;
  result?: string;
  stdout: string;
  stderr: string;
  truncated?: boolean;
  timed_out?: boolean;
  kernel_restarted?: boolean;
  display_data?: CodeDisplayItem[];
  error?: CodeExecutionError;
  duration_ms: number;
}

const CAPABILITY_ID_RE = /^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const MAX_EXEC_TIMEOUT_SECONDS = 300;

function validateAccessMode(value: ComposableAccessMode | undefined): ComposableAccessMode | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (value !== "view" && value !== "control") {
    throw new Error(`accessMode must be 'view' or 'control', got ${String(value)}`);
  }
  return value;
}

function unwrapEnvelope<T>(payload: unknown, status = 200): T {
  if (payload && typeof payload === "object") {
    const obj = payload as Record<string, unknown>;
    if (obj.success === false) {
      const msg =
        (typeof obj.message === "string" && obj.message) ||
        (typeof obj.code === "string" && obj.code) ||
        "request failed";
      throw new SandboxError(status, msg, payload);
    }
    if ("data" in obj) {
      if (obj.success === true) {
        return obj.data as T;
      }
      const keys = Object.keys(obj);
      const envelopeKeys = new Set(["code", "message", "success", "data", "time", "latency"]);
      if (keys.every((k) => envelopeKeys.has(k))) {
        return obj.data as T;
      }
    }
  }
  return payload as T;
}

function assertSafePathSegment(value: string, fieldName: string): string {
  if (
    typeof value !== "string" ||
    !value ||
    value === "." ||
    value === ".." ||
    !SAFE_SEGMENT_RE.test(value)
  ) {
    throw new Error(
      `${fieldName} must be a safe single path segment (not '.', '..', or containing slashes)`
    );
  }
  return value;
}

function assertValidCapabilityId(value: string, fieldName = "capability"): string {
  if (typeof value !== "string" || !CAPABILITY_ID_RE.test(value)) {
    throw new Error(`${fieldName} must match ^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`);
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
  private readonly timeoutMs: number;

  constructor(options: ClientOptions = {}) {
    const raw = (options.endpoint ?? "http://127.0.0.1:8080").trim().replace(/\/+$/, "");
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Invalid sandbox endpoint: ${raw}`);
    }
    if (
      options.timeoutMs !== undefined &&
      (typeof options.timeoutMs !== "number" || !Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0)
    ) {
      throw new Error("timeoutMs must be a positive finite number");
    }
    const apiToken = options.apiToken?.trim() || undefined;
    if (apiToken && parsed.protocol === "http:" && !options.allowInsecureHttp) {
      const host = parsed.hostname.toLowerCase();
      const isIPv4Loopback = /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(host);
      const isLoopback = host === "localhost" || host === "::1" || host === "[::1]" || isIPv4Loopback;
      if (!isLoopback) {
        throw new Error(
          "Refusing to send apiToken over non-loopback plaintext http:// (use https:// or pass allowInsecureHttp: true)"
        );
      }
    }
    this.endpoint = raw;
    this.apiToken = apiToken;
    this.fetchFn = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
    this.timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  }

  private async requestWithMeta<T>(
    method: string,
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>,
    redirectMode?: RequestRedirect,
    timeoutMsOverride?: number
  ): Promise<{ data: T; headers: Headers; status: number }> {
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
    const effectiveTimeoutMs = timeoutMsOverride ?? this.timeoutMs;
    const signal =
      typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
        ? AbortSignal.timeout(effectiveTimeoutMs)
        : undefined;
    const init: RequestInit = {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      redirect: redirectMode ?? "error",
      signal,
    };
    const resp = await this.fetchFn(`${this.endpoint}${path}`, init);
    const text = await resp.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        if (resp.ok) {
          throw new SandboxError(resp.status, "invalid JSON response", text);
        }
        parsed = text;
      }
    }
    if (!resp.ok) {
      throw new SandboxError(resp.status, text || resp.statusText, parsed);
    }
    return { data: parsed as T, headers: resp.headers, status: resp.status };
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>,
    redirectMode?: RequestRedirect,
    timeoutMsOverride?: number
  ): Promise<T> {
    const res = await this.requestWithMeta<T>(
      method,
      path,
      body,
      extraHeaders,
      redirectMode,
      timeoutMsOverride
    );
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
    const safeId = assertSafePathSegment(id, "id");
    return this.request<T>("GET", `/instances/${encodeURIComponent(safeId)}`);
  }

  startInstance<T = unknown>(id: string): Promise<T> {
    const safeId = assertSafePathSegment(id, "id");
    return this.request<T>("POST", `/instances/${encodeURIComponent(safeId)}/start`);
  }

  stopInstance<T = unknown>(id: string): Promise<T> {
    const safeId = assertSafePathSegment(id, "id");
    return this.request<T>("POST", `/instances/${encodeURIComponent(safeId)}/stop`);
  }

  execCommand<T = { success: boolean; data: ExecResult }>(
    id: string,
    options: ExecCommandOptions
  ): Promise<T> {
    const safeId = assertSafePathSegment(id, "id");
    const rawSec =
      typeof options.timeout_seconds === "number" && Number.isFinite(options.timeout_seconds)
        ? options.timeout_seconds
        : 30;
    const clampedSec = Math.max(1, Math.min(Math.trunc(rawSec), MAX_EXEC_TIMEOUT_SECONDS));
    const execTimeoutMs = Math.max(this.timeoutMs, clampedSec * 1000 + 15_000);
    const payload: ExecCommandOptions =
      options.timeout_seconds !== undefined ? { ...options, timeout_seconds: clampedSec } : options;
    return this.request<T>(
      "POST",
      `/instances/${encodeURIComponent(safeId)}/exec`,
      payload,
      undefined,
      undefined,
      execTimeoutMs
    );
  }

  removeInstance<T = unknown>(id: string): Promise<T> {
    const safeId = assertSafePathSegment(id, "id");
    return this.request<T>("DELETE", `/instances/${encodeURIComponent(safeId)}`);
  }

  async startExecJob(id: string, options: ExecJobOptions): Promise<ExecJobSnapshot> {
    const safeId = assertSafePathSegment(id, "id");
    const payloadBody: ExecJobOptions = { ...options };
    if (payloadBody.timeout_seconds !== undefined) {
      const rawSec =
        typeof payloadBody.timeout_seconds === "number" &&
        Number.isFinite(payloadBody.timeout_seconds)
          ? payloadBody.timeout_seconds
          : 30;
      payloadBody.timeout_seconds = Math.max(
        1,
        Math.min(Math.trunc(rawSec), MAX_EXEC_TIMEOUT_SECONDS)
      );
    }
    if (payloadBody.idle_timeout_seconds !== undefined) {
      const rawIdle =
        typeof payloadBody.idle_timeout_seconds === "number" &&
        Number.isFinite(payloadBody.idle_timeout_seconds)
          ? payloadBody.idle_timeout_seconds
          : 0;
      payloadBody.idle_timeout_seconds = Math.max(
        0,
        Math.min(Math.trunc(rawIdle), MAX_EXEC_TIMEOUT_SECONDS)
      );
    }
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/instances/${encodeURIComponent(safeId)}/exec/jobs`,
      payloadBody
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid exec job payload");
    }
    return data as ExecJobSnapshot;
  }

  async pollExecJob(id: string, jobId: string, afterSeq = 0): Promise<ExecJobSnapshot> {
    const safeId = assertSafePathSegment(id, "id");
    const safeJobId = assertSafePathSegment(jobId, "jobId");
    if (!Number.isSafeInteger(afterSeq) || afterSeq < 0) {
      throw new Error("afterSeq must be a non-negative safe integer");
    }
    const query = afterSeq > 0 ? `?after_seq=${encodeURIComponent(String(afterSeq))}` : "";
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "GET",
      `/instances/${encodeURIComponent(safeId)}/exec/jobs/${encodeURIComponent(safeJobId)}${query}`
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid exec job payload");
    }
    return data as ExecJobSnapshot;
  }

  async cancelExecJob(id: string, jobId: string): Promise<ExecJobSnapshot> {
    const safeId = assertSafePathSegment(id, "id");
    const safeJobId = assertSafePathSegment(jobId, "jobId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/instances/${encodeURIComponent(safeId)}/exec/jobs/${encodeURIComponent(safeJobId)}/cancel`
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid exec job payload");
    }
    return data as ExecJobSnapshot;
  }

  async *streamExecJob(
    id: string,
    jobId: string,
    options: { afterSeq?: number; signal?: AbortSignal } = {}
  ): AsyncGenerator<ExecStreamEvent, void, void> {
    const safeId = assertSafePathSegment(id, "id");
    const safeJobId = assertSafePathSegment(jobId, "jobId");
    const afterSeq = options.afterSeq ?? 0;
    if (!Number.isSafeInteger(afterSeq) || afterSeq < 0) {
      throw new Error("afterSeq must be a non-negative safe integer");
    }
    const headers: Record<string, string> = { Accept: "text/event-stream" };
    if (this.apiToken) {
      headers.Authorization = `Bearer ${this.apiToken}`;
    }
    const query = afterSeq > 0 ? `?after_seq=${encodeURIComponent(String(afterSeq))}` : "";
    const resp = await this.fetchFn(
      `${this.endpoint}/instances/${encodeURIComponent(safeId)}/exec/jobs/${encodeURIComponent(safeJobId)}/stream${query}`,
      {
        method: "GET",
        headers,
        redirect: "error",
        signal: options.signal,
      }
    );
    if (!resp.ok) {
      const text = await resp.text();
      let parsed: unknown = text;
      if (text) {
        try {
          parsed = JSON.parse(text);
        } catch {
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
    let eventId: number | undefined;
    let dataLines: string[] = [];

    const flushEvent = (): ExecStreamEvent | null => {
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
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawData);
      } catch {
        throw new SandboxError(resp.status, "invalid JSON in SSE event", rawData);
      }
      if (name === "chunk") {
        return { event: "chunk", id: curId, data: parsed as ExecOutputChunk };
      }
      return { event: "done", id: curId, data: parsed as ExecJobSnapshot };
    };

    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          buffer += decoder.decode();
          break;
        }
        buffer += decoder.decode(value, { stream: true });
        let nl: number;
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
          } else if (line.startsWith("id:")) {
            const parsedId = Number(line.slice(3).trim());
            if (Number.isSafeInteger(parsedId) && parsedId >= 0) {
              eventId = parsedId;
            }
          } else if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).trimStart());
          }
        }
      }
      const tail = flushEvent();
      if (tail) {
        yield tail;
      }
    } finally {
      reader.releaseLock();
    }
  }

  async createCodeContext(id: string, spec: CodeContextSpec = {}): Promise<CodeContextInfo> {
    const safeId = assertSafePathSegment(id, "id");
    const payload: Record<string, unknown> = {
      language: spec.language ?? "python",
    };
    if (spec.cwd) {
      payload.cwd = spec.cwd;
    }
    if (spec.env) {
      payload.env = spec.env;
    }
    const { data: respPayload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/instances/${encodeURIComponent(safeId)}/code/contexts`,
      payload
    );
    const data = unwrapEnvelope<unknown>(respPayload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid code context payload");
    }
    return data as CodeContextInfo;
  }

  async listCodeContexts(id: string): Promise<CodeContextInfo[]> {
    const safeId = assertSafePathSegment(id, "id");
    const { data: respPayload, status } = await this.requestWithMeta<unknown>(
      "GET",
      `/instances/${encodeURIComponent(safeId)}/code/contexts`
    );
    const data = unwrapEnvelope<unknown>(respPayload, status);
    if (!Array.isArray(data)) {
      throw new Error("sandbox returned invalid code contexts payload");
    }
    return data as CodeContextInfo[];
  }

  async executeCode(
    id: string,
    contextId: string,
    code: string,
    options: CodeExecuteOptions = {}
  ): Promise<CodeExecutionResult> {
    const safeId = assertSafePathSegment(id, "id");
    const safeCtxId = assertSafePathSegment(contextId, "contextId");
    const payload: Record<string, unknown> = { code };
    let effectiveTimeoutMs = Math.max(this.timeoutMs, 45_000);
    if (options.timeoutSeconds !== undefined) {
      if (typeof options.timeoutSeconds !== "number" || !Number.isFinite(options.timeoutSeconds)) {
        throw new Error("timeoutSeconds must be a finite number");
      }
      const clamped = Math.max(1, Math.min(Math.trunc(options.timeoutSeconds), MAX_EXEC_TIMEOUT_SECONDS));
      payload.timeout_seconds = clamped;
      effectiveTimeoutMs = Math.max(this.timeoutMs, (clamped + 15) * 1000);
    }
    const { data: respPayload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/instances/${encodeURIComponent(safeId)}/code/contexts/${encodeURIComponent(safeCtxId)}/execute`,
      payload,
      undefined,
      undefined,
      effectiveTimeoutMs
    );
    const data = unwrapEnvelope<unknown>(respPayload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid code execution payload");
    }
    return data as CodeExecutionResult;
  }

  async resetCodeContext(id: string, contextId: string): Promise<CodeContextInfo> {
    const safeId = assertSafePathSegment(id, "id");
    const safeCtxId = assertSafePathSegment(contextId, "contextId");
    const { data: respPayload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/instances/${encodeURIComponent(safeId)}/code/contexts/${encodeURIComponent(safeCtxId)}/reset`
    );
    const data = unwrapEnvelope<unknown>(respPayload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid code context payload");
    }
    return data as CodeContextInfo;
  }

  async deleteCodeContext(id: string, contextId: string): Promise<CodeContextDeleteResult> {
    const safeId = assertSafePathSegment(id, "id");
    const safeCtxId = assertSafePathSegment(contextId, "contextId");
    const { data: respPayload, status } = await this.requestWithMeta<unknown>(
      "DELETE",
      `/instances/${encodeURIComponent(safeId)}/code/contexts/${encodeURIComponent(safeCtxId)}`
    );
    const data = unwrapEnvelope<unknown>(respPayload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid code context delete payload");
    }
    return data as CodeContextDeleteResult;
  }

  // ---------------------------------------------------------------------------
  // Local Composable Capabilities (/composable/*)
  // ---------------------------------------------------------------------------

  async listCapabilities(): Promise<ComposableCapability[]> {
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "GET",
      "/composable/capabilities",
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!Array.isArray(data)) {
      throw new Error("sandbox returned invalid capabilities payload");
    }
    return data as ComposableCapability[];
  }

  async listNetworkPolicies(): Promise<ComposableNetworkPolicy[]> {
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "GET",
      "/composable/network-policies",
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!Array.isArray(data)) {
      throw new Error("sandbox returned invalid network policies payload");
    }
    return data as ComposableNetworkPolicy[];
  }

  async createWorkspace(options: CreateComposableWorkspaceOptions): Promise<ComposableWorkspace> {
    const id = assertSafePathSegment(options.id, "id");
    const capabilities = options.capabilities.map((cap) =>
      assertValidCapabilityId(cap, "capabilities item")
    );
    const body: Record<string, unknown> = { id, capabilities };
    if (options.networkPolicyRef !== undefined && options.networkPolicyRef.trim().length > 0) {
      body.network_policy_ref = assertValidCapabilityId(
        options.networkPolicyRef.trim(),
        "networkPolicyRef"
      );
    }
    const { data: payload, headers, status } = await this.requestWithMeta<unknown>(
      "POST",
      "/composable/workspaces",
      body,
      undefined,
      "manual"
    );
    const ws = unwrapEnvelope<unknown>(payload, status);
    if (!ws || typeof ws !== "object" || Array.isArray(ws)) {
      throw new Error("sandbox returned invalid workspace payload");
    }
    const typed = ws as ComposableWorkspace;
    const etag = headers.get("etag") ?? undefined;
    return etag !== undefined ? { ...typed, etag } : typed;
  }

  async listWorkspaces(): Promise<ComposableWorkspace[]> {
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "GET",
      "/composable/workspaces",
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!Array.isArray(data)) {
      throw new Error("sandbox returned invalid workspaces payload");
    }
    return data as ComposableWorkspace[];
  }

  async inspectWorkspace(workspaceId: string): Promise<ComposableWorkspace> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const { data: payload, headers, status } = await this.requestWithMeta<unknown>(
      "GET",
      `/composable/workspaces/${encodeURIComponent(id)}`,
      undefined,
      undefined,
      "manual"
    );
    const ws = unwrapEnvelope<unknown>(payload, status);
    if (!ws || typeof ws !== "object" || Array.isArray(ws)) {
      throw new Error("sandbox returned invalid workspace payload");
    }
    const typed = ws as ComposableWorkspace;
    const etag = headers.get("etag") ?? undefined;
    return etag !== undefined ? { ...typed, etag } : typed;
  }

  async attachSlot(
    workspaceId: string,
    options: AttachComposableSlotOptions
  ): Promise<ComposableSlot> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const capability = assertValidCapabilityId(options.capability, "capability");
    const accessMode = validateAccessMode(options.accessMode);
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);

    const body: Record<string, unknown> = { capability };
    if (accessMode !== undefined) {
      body.access_mode = accessMode;
    }
    if (expectedGeneration !== undefined) {
      body.expected_generation = expectedGeneration;
    }
    const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/slots`,
      body,
      headers,
      "manual"
    );
    const slot = unwrapEnvelope<unknown>(payload, status);
    if (!slot || typeof slot !== "object" || Array.isArray(slot)) {
      throw new Error("sandbox returned invalid slot payload");
    }
    const typed = slot as ComposableSlot;
    if (accessMode !== undefined && typed.access_mode !== accessMode) {
      throw new Error(
        `sandbox slot access_mode mismatch: requested ${accessMode}, got ${String(typed.access_mode)}`
      );
    }
    return typed;
  }

  async ensureCapability(
    workspaceId: string,
    capability: string,
    options: EnsureComposableCapabilityOptions = {}
  ): Promise<ComposableEnsureResult> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const cap = assertValidCapabilityId(capability, "capability");
    const accessMode = validateAccessMode(options.accessMode);
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);

    const body: Record<string, unknown> = {};
    if (accessMode !== undefined) {
      body.access_mode = accessMode;
    }
    if (expectedGeneration !== undefined) {
      body.expected_generation = expectedGeneration;
    }
    const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;

    const { data: payload, headers: respHeaders, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/capabilities/${encodeURIComponent(cap)}/ensure`,
      Object.keys(body).length > 0 ? body : undefined,
      headers,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid ensure capability payload");
    }
    const typed = data as ComposableEnsureResult;
    if (accessMode !== undefined && typed.slot?.access_mode !== accessMode) {
      throw new Error(
        `sandbox slot access_mode mismatch: requested ${accessMode}, got ${String(typed.slot?.access_mode)}`
      );
    }
    const etag = respHeaders.get("etag") ?? undefined;
    return etag !== undefined ? { ...typed, etag } : typed;
  }

  async execInWorkspace(
    workspaceId: string,
    options: WorkspaceExecOptions
  ): Promise<ComposableWorkspaceExecResult> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);
    const body: Record<string, unknown> = { command: options.command };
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
    const { data: payload, headers: respHeaders, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/exec`,
      body,
      headers,
      "manual",
      effectiveTimeoutMs
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid workspace exec payload");
    }
    const typed = data as ComposableWorkspaceExecResult;
    const etag = respHeaders.get("etag") ?? undefined;
    return etag !== undefined ? { ...typed, etag } : typed;
  }

  async createWorkspaceCodeContext(
    workspaceId: string,
    options: CreateWorkspaceCodeContextOptions = {}
  ): Promise<WorkspaceCodeContextInfo> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);
    const body: Record<string, unknown> = {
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
    const { data: payload, headers: respHeaders, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/code/contexts`,
      body,
      headers,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid workspace code context payload");
    }
    const typed = data as WorkspaceCodeContextInfo;
    const etag = respHeaders.get("etag") ?? undefined;
    return etag !== undefined ? { ...typed, etag } : typed;
  }

  async listWorkspaceCodeContexts(workspaceId: string): Promise<WorkspaceCodeContextInfo[]> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "GET",
      `/composable/workspaces/${encodeURIComponent(id)}/code/contexts`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!Array.isArray(data)) {
      throw new Error("sandbox returned invalid workspace code contexts payload");
    }
    return data as WorkspaceCodeContextInfo[];
  }

  async executeWorkspaceCode(
    workspaceId: string,
    contextId: string,
    code: string,
    options: CodeExecuteOptions = {}
  ): Promise<WorkspaceCodeExecutionResult> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const cid = assertSafePathSegment(contextId, "contextId");
    const body: Record<string, unknown> = { code };
    let effectiveTimeoutMs = Math.max(this.timeoutMs, 45_000);
    if (options.timeoutSeconds !== undefined) {
      if (typeof options.timeoutSeconds !== "number" || !Number.isFinite(options.timeoutSeconds)) {
        throw new Error("timeoutSeconds must be a finite number");
      }
      const clamped = Math.max(1, Math.min(Math.trunc(options.timeoutSeconds), MAX_EXEC_TIMEOUT_SECONDS));
      body.timeout_seconds = clamped;
      effectiveTimeoutMs = Math.max(this.timeoutMs, (clamped + 15) * 1000);
    }
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/code/contexts/${encodeURIComponent(cid)}/execute`,
      body,
      undefined,
      "manual",
      effectiveTimeoutMs
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid workspace code execution payload");
    }
    return data as WorkspaceCodeExecutionResult;
  }

  async resetWorkspaceCodeContext(
    workspaceId: string,
    contextId: string
  ): Promise<WorkspaceCodeContextInfo> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const cid = assertSafePathSegment(contextId, "contextId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/code/contexts/${encodeURIComponent(cid)}/reset`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid workspace code context payload");
    }
    return data as WorkspaceCodeContextInfo;
  }

  async deleteWorkspaceCodeContext(
    workspaceId: string,
    contextId: string
  ): Promise<CodeContextDeleteResult> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const cid = assertSafePathSegment(contextId, "contextId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "DELETE",
      `/composable/workspaces/${encodeURIComponent(id)}/code/contexts/${encodeURIComponent(cid)}`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid workspace code context delete payload");
    }
    return data as CodeContextDeleteResult;
  }

  async detachSlot(
    workspaceId: string,
    capability: string,
    options: ComposableGenerationPrecondition = {}
  ): Promise<ComposableSlotDetachResult> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const cap = assertValidCapabilityId(capability, "capability");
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
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "DELETE",
      path,
      undefined,
      headers,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid detach confirmation payload");
    }
    const obj = data as Record<string, unknown>;
    if (obj.workspace_id !== id || obj.capability !== cap) {
      throw new Error(
        `sandbox detach confirmation mismatch: expected (${id}, ${cap}), got (${String(obj.workspace_id)}, ${String(obj.capability)})`
      );
    }
    return { workspace_id: id, capability: cap };
  }

  async destroyWorkspace(
    workspaceId: string,
    options: ComposableGenerationPrecondition = {}
  ): Promise<ComposableWorkspaceDeleteResult> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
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
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "DELETE",
      path,
      undefined,
      headers,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid destroy confirmation payload");
    }
    const obj = data as Record<string, unknown>;
    if (obj.id !== id) {
      throw new Error(`sandbox destroy confirmation mismatch for ${id}`);
    }
    return { id };
  }

  async issueSlotGrant(
    workspaceId: string,
    capability: string,
    options: IssueComposableGrantOptions = {}
  ): Promise<ComposableGrant> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const cap = assertValidCapabilityId(capability, "capability");
    const accessMode = validateAccessMode(options.accessMode);
    const bodyObj: Record<string, unknown> = {};
    if (accessMode !== undefined) {
      bodyObj.access_mode = accessMode;
    }
    if (options.autoAttach) {
      bodyObj.auto_attach = true;
    }
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);
    if (expectedGeneration !== undefined) {
      bodyObj.expected_generation = expectedGeneration;
    }
    const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
    const body = Object.keys(bodyObj).length > 0 ? bodyObj : undefined;
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/slots/${encodeURIComponent(cap)}/grants`,
      body,
      headers,
      "manual"
    );
    const grant = unwrapEnvelope<unknown>(payload, status);
    if (!grant || typeof grant !== "object" || Array.isArray(grant)) {
      throw new Error("sandbox returned invalid grant payload");
    }
    const typed = grant as ComposableGrant;
    if (accessMode !== undefined && typed.access_mode !== accessMode) {
      let revokeNote = "";
      if (typeof typed.grant_id === "string" && typed.grant_id.length > 0) {
        try {
          const rev = await this.revokeGrant(typed.grant_id);
          if (!rev.revoked) {
            revokeNote = `; compensating revoke of grant_id=${typed.grant_id} returned revoked=false`;
          }
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err);
          revokeNote = `; compensating revoke of grant_id=${typed.grant_id} failed: ${detail}`;
        }
      }
      throw new Error(
        `sandbox grant access_mode mismatch: requested ${accessMode}, got ${String(typed.access_mode)}${revokeNote}`
      );
    }
    return typed;
  }

  async revokeGrant(grantId: string): Promise<ComposableGrantRevokeResult> {
    const id = assertSafePathSegment(grantId, "grantId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "DELETE",
      `/composable/grants/${encodeURIComponent(id)}`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid revoke confirmation payload");
    }
    const obj = data as Record<string, unknown>;
    if (obj.grant_id !== id || !("revoked" in obj)) {
      throw new Error(`sandbox revoke confirmation invalid for ${id}`);
    }
    const rawRevoked = obj.revoked;
    let revoked: boolean;
    if (typeof rawRevoked === "boolean") {
      revoked = rawRevoked;
    } else if (typeof rawRevoked === "string" && (rawRevoked.toLowerCase() === "true" || rawRevoked.toLowerCase() === "false")) {
      revoked = rawRevoked.toLowerCase() === "true";
    } else {
      throw new Error(`sandbox revoke confirmation returned invalid revoked flag: ${String(rawRevoked)}`);
    }
    return { grant_id: id, revoked };
  }

  async createSnapshot(
    workspaceId: string,
    options: CreateComposableSnapshotOptions = {}
  ): Promise<ComposableSnapshot> {
    const id = assertSafePathSegment(workspaceId, "workspaceId");
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);
    const body: Record<string, unknown> = {};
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
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(id)}/snapshots`,
      Object.keys(body).length > 0 ? body : undefined,
      headers,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid snapshot payload");
    }
    return data as ComposableSnapshot;
  }

  async listSnapshots(workspaceId?: string): Promise<ComposableSnapshot[]> {
    const path =
      workspaceId !== undefined
        ? `/composable/workspaces/${encodeURIComponent(assertSafePathSegment(workspaceId, "workspaceId"))}/snapshots`
        : "/composable/snapshots";
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "GET",
      path,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!Array.isArray(data)) {
      throw new Error("sandbox returned invalid snapshots payload");
    }
    return data as ComposableSnapshot[];
  }

  async restoreSnapshot(
    workspaceId: string,
    snapshotId: string,
    options: ComposableGenerationPrecondition = {}
  ): Promise<ComposableSnapshot> {
    const wsId = assertSafePathSegment(workspaceId, "workspaceId");
    const snapId = assertSafePathSegment(snapshotId, "snapshotId");
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const ifMatch = formatIfMatch(options.ifMatch);
    const body = expectedGeneration !== undefined ? { expected_generation: expectedGeneration } : undefined;
    const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(wsId)}/snapshots/${encodeURIComponent(snapId)}/restore`,
      body,
      headers,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid snapshot restore payload");
    }
    return data as ComposableSnapshot;
  }

  async deleteSnapshot(snapshotId: string): Promise<ComposableSnapshotDeleteResult> {
    const snapId = assertSafePathSegment(snapshotId, "snapshotId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "DELETE",
      `/composable/snapshots/${encodeURIComponent(snapId)}`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid snapshot delete payload");
    }
    const obj = data as Record<string, unknown>;
    if (obj.snapshot_id !== snapId || typeof obj.deleted !== "boolean") {
      throw new Error(`sandbox snapshot delete confirmation invalid for ${snapId}`);
    }
    return { snapshot_id: snapId, deleted: obj.deleted };
  }

  async captureSlotFrame(
    workspaceId: string,
    slot: string,
    options: CaptureSlotFrameOptions = {}
  ): Promise<SlotFrameResult> {
    const wsId = assertSafePathSegment(workspaceId, "workspaceId");
    const slotCap = assertValidCapabilityId(slot, "slot");
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    const expectedSlotGeneration = validatePositiveGeneration(
      options.expectedSlotGeneration,
      "expectedSlotGeneration"
    );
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
      if (
        options.surface !== "auto" &&
        options.surface !== "desktop_display" &&
        options.surface !== "browser_page"
      ) {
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

    const headers: Record<string, string> = {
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
    const signal =
      typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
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
      let parsed: unknown = text || null;
      if (text) {
        try {
          parsed = JSON.parse(text);
        } catch {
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
    const resolvedFormat: SlotFrameFormat =
      rawCT === "image/webp" ? "webp" : rawCT === "image/png" ? "png" : options.format ?? "png";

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

  async issueComposableConnection(
    workspaceId: string,
    slot: string,
    options: IssueComposableConnectionOptions
  ): Promise<ComposableLiveConnection> {
    const wsId = assertSafePathSegment(workspaceId, "workspaceId");
    const slotCap = assertValidCapabilityId(slot, "slot");
    const protocol = options.protocolProfile;
    if (
      protocol !== "product-rfb.v1" &&
      protocol !== "product-terminal.v1" &&
      protocol !== "product-browser-live.v1" &&
      protocol !== "product-desktop.v1"
    ) {
      throw new Error(`unsupported protocolProfile ${String(protocol)}`);
    }
    const accessMode: ComposableAccessMode = options.accessMode ?? "view";
    if (accessMode !== "view" && accessMode !== "control") {
      throw new Error(`accessMode must be "view" or "control", got ${String(accessMode)}`);
    }
    const body: Record<string, unknown> = {
      access_mode: accessMode,
      protocol_profile: protocol,
    };
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    if (expectedGeneration !== undefined) {
      body.expected_generation = expectedGeneration;
    }
    const expectedSlotGeneration = validatePositiveGeneration(
      options.expectedSlotGeneration,
      "expectedSlotGeneration"
    );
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
      if (
        !Number.isInteger(options.controlLeaseTTLSeconds) ||
        options.controlLeaseTTLSeconds < 5 ||
        options.controlLeaseTTLSeconds > 120
      ) {
        throw new Error("controlLeaseTTLSeconds must be an integer between 5 and 120");
      }
      body.control_lease_ttl_seconds = options.controlLeaseTTLSeconds;
    }
    if (options.takeover) {
      body.takeover = true;
    }
    const ifMatch = formatIfMatch(options.ifMatch);
    const headers = ifMatch !== undefined ? { "If-Match": ifMatch } : undefined;
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(wsId)}/slots/${encodeURIComponent(slotCap)}/connections`,
      body,
      headers,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid live connection payload");
    }
    return data as ComposableLiveConnection;
  }

  async setComposableConnectionMode(
    connectionId: string,
    options: UpdateComposableConnectionModeOptions
  ): Promise<ComposableConnectionModeStatus> {
    const cid = assertSafePathSegment(connectionId, "connectionId");
    const accessMode = options.accessMode;
    if (accessMode !== "view" && accessMode !== "control") {
      throw new Error(`accessMode must be "view" or "control", got ${String(accessMode)}`);
    }
    const body: Record<string, unknown> = { access_mode: accessMode };
    if (options.controlLeaseId !== undefined && options.controlLeaseId.trim().length > 0) {
      body.control_lease_id = assertSafePathSegment(options.controlLeaseId.trim(), "controlLeaseId");
    }
    if (options.controlLeaseTTLSeconds !== undefined) {
      if (
        !Number.isInteger(options.controlLeaseTTLSeconds) ||
        options.controlLeaseTTLSeconds < 5 ||
        options.controlLeaseTTLSeconds > 120
      ) {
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
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/connections/${encodeURIComponent(cid)}/mode`,
      body,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid live connection mode payload");
    }
    return data as ComposableConnectionModeStatus;
  }

  async revokeComposableConnection(connectionId: string): Promise<ComposableConnectionRevokeResult> {
    const cid = assertSafePathSegment(connectionId, "connectionId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "DELETE",
      `/composable/connections/${encodeURIComponent(cid)}`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid live connection revoke payload");
    }
    const obj = data as Record<string, unknown>;
    return {
      connection_id: typeof obj.connection_id === "string" ? obj.connection_id : cid,
      revoked: typeof obj.revoked === "boolean" ? obj.revoked : true,
    };
  }

  async acquireComposableControlLease(
    workspaceId: string,
    slot: string,
    options: AcquireComposableControlLeaseOptions = {}
  ): Promise<ComposableControlLease> {
    const wsId = assertSafePathSegment(workspaceId, "workspaceId");
    const slotCap = assertValidCapabilityId(slot, "slot");
    const body: Record<string, unknown> = {};
    const expectedGeneration = validatePositiveGeneration(
      options.expectedGeneration,
      "expectedGeneration"
    );
    if (expectedGeneration !== undefined) {
      body.expected_generation = expectedGeneration;
    }
    const expectedSlotGeneration = validatePositiveGeneration(
      options.expectedSlotGeneration,
      "expectedSlotGeneration"
    );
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
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(wsId)}/slots/${encodeURIComponent(slotCap)}/control-leases`,
      body,
      headers,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid control lease payload");
    }
    return data as ComposableControlLease;
  }

  async renewComposableControlLease(
    controlLeaseId: string,
    ttlSeconds?: number
  ): Promise<ComposableControlLease> {
    const lid = assertSafePathSegment(controlLeaseId, "controlLeaseId");
    const body: Record<string, unknown> = {};
    if (ttlSeconds !== undefined) {
      if (!Number.isInteger(ttlSeconds) || ttlSeconds < 5 || ttlSeconds > 120) {
        throw new Error("ttlSeconds must be an integer between 5 and 120");
      }
      body.ttl_seconds = ttlSeconds;
    }
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/control-leases/${encodeURIComponent(lid)}/renew`,
      body,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid control lease renew payload");
    }
    return data as ComposableControlLease;
  }

  async releaseComposableControlLease(
    controlLeaseId: string
  ): Promise<ComposableControlLeaseReleaseResult> {
    const lid = assertSafePathSegment(controlLeaseId, "controlLeaseId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "DELETE",
      `/composable/control-leases/${encodeURIComponent(lid)}`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid control lease release payload");
    }
    const obj = data as Record<string, unknown>;
    return {
      control_lease_id: typeof obj.control_lease_id === "string" ? obj.control_lease_id : lid,
      released: typeof obj.released === "boolean" ? obj.released : true,
    };
  }

  async startSlotRecording(
    workspaceId: string,
    slot: string,
    options: StartSlotRecordingOptions = {}
  ): Promise<ComposableRecording> {
    const wsId = assertSafePathSegment(workspaceId, "workspaceId");
    const slotCap = assertValidCapabilityId(slot, "slot");
    const body: Record<string, unknown> = {};
    if (options.profile !== undefined) body.profile = options.profile;
    if (options.surface !== undefined) body.surface = options.surface;
    if (options.width !== undefined) body.width = options.width;
    if (options.height !== undefined) body.height = options.height;
    if (options.fps !== undefined) body.fps = options.fps;
    if (options.bitrateKbps !== undefined) body.bitrate_kbps = options.bitrateKbps;
    if (options.keyframeIntervalSeconds !== undefined) {
      body.keyframe_interval_seconds = options.keyframeIntervalSeconds;
    }
    if (options.maxDurationSeconds !== undefined) {
      body.max_duration_seconds = options.maxDurationSeconds;
    }
    if (options.maxBytes !== undefined) body.max_bytes = options.maxBytes;
    if (options.retentionSeconds !== undefined) body.retention_seconds = options.retentionSeconds;
    const expWS = validatePositiveGeneration(
      options.expectedWorkspaceGeneration,
      "expectedWorkspaceGeneration"
    );
    if (expWS !== undefined) body.expected_workspace_generation = expWS;
    const expSlot = validatePositiveGeneration(
      options.expectedSlotGeneration,
      "expectedSlotGeneration"
    );
    if (expSlot !== undefined) body.expected_slot_generation = expSlot;

    const headers: Record<string, string> = {};
    if (options.idempotencyKey && options.idempotencyKey.trim().length > 0) {
      headers["Idempotency-Key"] = options.idempotencyKey.trim();
    }
    const ifMatch = formatIfMatch(options.ifMatch);
    if (ifMatch !== undefined) headers["If-Match"] = ifMatch;

    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/workspaces/${encodeURIComponent(wsId)}/slots/${encodeURIComponent(slotCap)}/recordings`,
      body,
      Object.keys(headers).length > 0 ? headers : undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid recording payload");
    }
    return data as ComposableRecording;
  }

  async getRecording(recordingId: string): Promise<ComposableRecording> {
    const rid = assertSafePathSegment(recordingId, "recordingId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "GET",
      `/composable/recordings/${encodeURIComponent(rid)}`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid recording payload");
    }
    return data as ComposableRecording;
  }

  async listWorkspaceRecordings(
    workspaceId: string,
    options: ListWorkspaceRecordingsOptions = {}
  ): Promise<ComposableRecordingList> {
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
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "GET",
      `/composable/workspaces/${encodeURIComponent(wsId)}/recordings${qs ? `?${qs}` : ""}`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid recording list payload");
    }
    return data as ComposableRecordingList;
  }

  async sampleRecordingClock(recordingId: string): Promise<ComposableRecordingClock> {
    const rid = assertSafePathSegment(recordingId, "recordingId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "GET",
      `/composable/recordings/${encodeURIComponent(rid)}/clock`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid recording clock payload");
    }
    return data as ComposableRecordingClock;
  }

  async finalizeRecording(recordingId: string): Promise<ComposableRecording> {
    const rid = assertSafePathSegment(recordingId, "recordingId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "POST",
      `/composable/recordings/${encodeURIComponent(rid)}/finalize`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid recording finalize payload");
    }
    return data as ComposableRecording;
  }

  async fetchRecordingVideo(
    recordingId: string,
    options: FetchRecordingVideoOptions = {}
  ): Promise<ComposableRecordingVideoResponse> {
    const rid = assertSafePathSegment(recordingId, "recordingId");
    const method = options.method ?? "GET";
    if (method !== "GET" && method !== "HEAD") {
      throw new Error(`unsupported recording video method ${String(method)} (want GET or HEAD)`);
    }
    const headers: Record<string, string> = {};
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
    const signal =
      typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
        ? AbortSignal.timeout(effectiveTimeoutMs)
        : undefined;
    const resp = await this.fetchFn(
      `${this.endpoint}/composable/recordings/${encodeURIComponent(rid)}/video`,
      {
        method,
        headers,
        redirect: "manual",
        signal,
      }
    );
    if (resp.status !== 200 && resp.status !== 206) {
      let text = "";
      if (resp.body && typeof resp.body.getReader === "function") {
        const reader = resp.body.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;
        try {
          while (total < 65536) {
            const { done, value } = await reader.read();
            if (done || !value) break;
            const slice = value.subarray(0, 65536 - total);
            chunks.push(slice);
            total += slice.byteLength;
            if (total >= 65536) {
              await reader.cancel();
              break;
            }
          }
        } finally {
          reader.releaseLock();
        }
        const merged = new Uint8Array(total);
        let offset = 0;
        for (const ch of chunks) {
          merged.set(ch, offset);
          offset += ch.byteLength;
        }
        text = new TextDecoder().decode(merged);
      } else {
        text = (await resp.text()).slice(0, 65536);
      }
      let parsed: unknown = text || null;
      if (text) {
        try {
          parsed = JSON.parse(text);
        } catch {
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

  async deleteRecording(recordingId: string): Promise<ComposableRecordingDeleteResult> {
    const rid = assertSafePathSegment(recordingId, "recordingId");
    const { data: payload, status } = await this.requestWithMeta<unknown>(
      "DELETE",
      `/composable/recordings/${encodeURIComponent(rid)}`,
      undefined,
      undefined,
      "manual"
    );
    const data = unwrapEnvelope<unknown>(payload, status);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("sandbox returned invalid recording delete payload");
    }
    const obj = data as Record<string, unknown>;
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
