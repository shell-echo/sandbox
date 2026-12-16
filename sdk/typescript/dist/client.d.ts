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
export declare class SandboxError extends Error {
    readonly status: number;
    readonly payload: unknown;
    constructor(status: number, message: string, payload?: unknown);
}
export declare class SandboxClient {
    private readonly endpoint;
    private readonly apiToken?;
    private readonly fetchFn;
    constructor(options?: ClientOptions);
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
}
