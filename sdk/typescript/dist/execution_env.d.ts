import type { SandboxClient } from "./client.js";
export interface ExecutionEnvExecOptions {
    cwd?: string;
    timeoutSeconds?: number;
    capability?: string;
}
export interface ExecutionEnvExecResult {
    stdout: string;
    stderr: string;
    exitCode: number;
    workspaceGeneration: number;
}
export interface WorkspaceChangesResponse {
    workspace_id: string;
    workspace_generation: number;
    baseline_snapshot_id?: string;
    total_files: number;
    files?: Array<{
        path: string;
        size: number;
        sha256: string;
    }>;
    diff?: {
        added: string[];
        modified: string[];
        deleted: string[];
    };
}
/**
 * WorkspaceExecutionEnv adapter for TypeScript Agent Harnesses (ADR 0058),
 * providing symlink-confined file R/W, bounded grep, and workspace exec on top
 * of SandboxClient.
 */
export declare class WorkspaceExecutionEnv {
    private readonly client;
    private generation?;
    readonly workspaceId: string;
    private readonly defaultCapability;
    constructor(client: SandboxClient, workspaceId: string, defaultCapability?: string);
    get workspaceGeneration(): number | undefined;
    exec(command: string, opts?: ExecutionEnvExecOptions): Promise<ExecutionEnvExecResult>;
    readFile(relPath: string, startLine?: number, endLine?: number): Promise<string>;
    writeFile(relPath: string, content: string): Promise<void>;
    grep(pattern: string, relPath?: string, maxMatches?: number): Promise<string[]>;
}
