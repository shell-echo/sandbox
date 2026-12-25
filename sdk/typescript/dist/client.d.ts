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
export type ExecJobState = "running" | "exited" | "timed_out" | "idle_timed_out" | "cancelled" | "failed";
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
export type ExecStreamEvent = {
    event: "chunk";
    id?: number;
    data: ExecOutputChunk;
} | {
    event: "done";
    id?: number;
    data: ExecJobSnapshot;
};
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
export type ComposableRecordingState = "starting" | "recording" | "finalizing" | "ready" | "deleting" | "deleted" | "failed";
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
export type LiveProtocolProfile = "product-rfb.v1" | "product-terminal.v1" | "product-browser-live.v1" | "product-desktop.v1";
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
export declare class SandboxError extends Error {
    readonly status: number;
    readonly payload: unknown;
    constructor(status: number, message: string, payload?: unknown);
    get code(): string | undefined;
}
export declare class SandboxClient {
    private readonly endpoint;
    private readonly apiToken?;
    private readonly fetchFn;
    private readonly timeoutMs;
    constructor(options?: ClientOptions);
    private requestWithMeta;
    private request;
    health<T = unknown>(): Promise<T>;
    createInstance<T = unknown>(spec?: CreateInstanceSpec): Promise<T>;
    listInstances<T = unknown>(): Promise<T>;
    inspectInstance<T = unknown>(id: string): Promise<T>;
    startInstance<T = unknown>(id: string): Promise<T>;
    stopInstance<T = unknown>(id: string): Promise<T>;
    execCommand<T = {
        success: boolean;
        data: ExecResult;
    }>(id: string, options: ExecCommandOptions): Promise<T>;
    removeInstance<T = unknown>(id: string): Promise<T>;
    startExecJob(id: string, options: ExecJobOptions): Promise<ExecJobSnapshot>;
    pollExecJob(id: string, jobId: string, afterSeq?: number): Promise<ExecJobSnapshot>;
    cancelExecJob(id: string, jobId: string): Promise<ExecJobSnapshot>;
    streamExecJob(id: string, jobId: string, options?: {
        afterSeq?: number;
        signal?: AbortSignal;
    }): AsyncGenerator<ExecStreamEvent, void, void>;
    createCodeContext(id: string, spec?: CodeContextSpec): Promise<CodeContextInfo>;
    listCodeContexts(id: string): Promise<CodeContextInfo[]>;
    executeCode(id: string, contextId: string, code: string, options?: CodeExecuteOptions): Promise<CodeExecutionResult>;
    resetCodeContext(id: string, contextId: string): Promise<CodeContextInfo>;
    deleteCodeContext(id: string, contextId: string): Promise<CodeContextDeleteResult>;
    listCapabilities(): Promise<ComposableCapability[]>;
    listNetworkPolicies(): Promise<ComposableNetworkPolicy[]>;
    createWorkspace(options: CreateComposableWorkspaceOptions): Promise<ComposableWorkspace>;
    listWorkspaces(): Promise<ComposableWorkspace[]>;
    inspectWorkspace(workspaceId: string): Promise<ComposableWorkspace>;
    attachSlot(workspaceId: string, options: AttachComposableSlotOptions): Promise<ComposableSlot>;
    ensureCapability(workspaceId: string, capability: string, options?: EnsureComposableCapabilityOptions): Promise<ComposableEnsureResult>;
    execInWorkspace(workspaceId: string, options: WorkspaceExecOptions): Promise<ComposableWorkspaceExecResult>;
    createWorkspaceCodeContext(workspaceId: string, options?: CreateWorkspaceCodeContextOptions): Promise<WorkspaceCodeContextInfo>;
    listWorkspaceCodeContexts(workspaceId: string): Promise<WorkspaceCodeContextInfo[]>;
    executeWorkspaceCode(workspaceId: string, contextId: string, code: string, options?: CodeExecuteOptions): Promise<WorkspaceCodeExecutionResult>;
    resetWorkspaceCodeContext(workspaceId: string, contextId: string): Promise<WorkspaceCodeContextInfo>;
    deleteWorkspaceCodeContext(workspaceId: string, contextId: string): Promise<CodeContextDeleteResult>;
    detachSlot(workspaceId: string, capability: string, options?: ComposableGenerationPrecondition): Promise<ComposableSlotDetachResult>;
    destroyWorkspace(workspaceId: string, options?: ComposableGenerationPrecondition): Promise<ComposableWorkspaceDeleteResult>;
    issueSlotGrant(workspaceId: string, capability: string, options?: IssueComposableGrantOptions): Promise<ComposableGrant>;
    revokeGrant(grantId: string): Promise<ComposableGrantRevokeResult>;
    createSnapshot(workspaceId: string, options?: CreateComposableSnapshotOptions): Promise<ComposableSnapshot>;
    listSnapshots(workspaceId?: string): Promise<ComposableSnapshot[]>;
    restoreSnapshot(workspaceId: string, snapshotId: string, options?: ComposableGenerationPrecondition): Promise<ComposableSnapshot>;
    deleteSnapshot(snapshotId: string): Promise<ComposableSnapshotDeleteResult>;
    captureSlotFrame(workspaceId: string, slot: string, options?: CaptureSlotFrameOptions): Promise<SlotFrameResult>;
    issueComposableConnection(workspaceId: string, slot: string, options: IssueComposableConnectionOptions): Promise<ComposableLiveConnection>;
    setComposableConnectionMode(connectionId: string, options: UpdateComposableConnectionModeOptions): Promise<ComposableConnectionModeStatus>;
    revokeComposableConnection(connectionId: string): Promise<ComposableConnectionRevokeResult>;
    acquireComposableControlLease(workspaceId: string, slot: string, options?: AcquireComposableControlLeaseOptions): Promise<ComposableControlLease>;
    renewComposableControlLease(controlLeaseId: string, ttlSeconds?: number): Promise<ComposableControlLease>;
    releaseComposableControlLease(controlLeaseId: string): Promise<ComposableControlLeaseReleaseResult>;
    startSlotRecording(workspaceId: string, slot: string, options?: StartSlotRecordingOptions): Promise<ComposableRecording>;
    getRecording(recordingId: string): Promise<ComposableRecording>;
    listWorkspaceRecordings(workspaceId: string, options?: ListWorkspaceRecordingsOptions): Promise<ComposableRecordingList>;
    sampleRecordingClock(recordingId: string): Promise<ComposableRecordingClock>;
    finalizeRecording(recordingId: string): Promise<ComposableRecording>;
    fetchRecordingVideo(recordingId: string, options?: FetchRecordingVideoOptions): Promise<ComposableRecordingVideoResponse>;
    deleteRecording(recordingId: string): Promise<ComposableRecordingDeleteResult>;
}
