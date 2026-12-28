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
  files?: Array<{ path: string; size: number; sha256: string }>;
  diff?: { added: string[]; modified: string[]; deleted: string[] };
}

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_WRITE_BYTES = 20 * 1024; // 20 KiB raw (~27 KiB base64, safely under 32 KiB /exec limit)

function validateSafeId(raw: string, field: string): string {
  const val = raw.trim();
  if (!val || val === "." || val === ".." || !SAFE_ID_RE.test(val)) {
    throw new Error(`invalid ${field}: ${raw}`);
  }
  return val;
}

function validateWorkspaceRelPath(raw: string): string {
  let p = raw.trim();
  if (p.startsWith("/mnt/user-data/")) {
    p = p.slice("/mnt/user-data/".length);
  } else if (p === "/mnt/user-data") {
    p = ".";
  }
  if (!p || p.startsWith("/") || p.includes("\0") || p.includes("\n") || p.includes("\r") || p.split("/").includes("..")) {
    throw new Error(`unsafe workspace relative path: ${raw}`);
  }
  return p;
}

function toBase64(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/**
 * WorkspaceExecutionEnv adapter for TypeScript Agent Harnesses (ADR 0058),
 * providing symlink-confined file R/W, bounded grep, and workspace exec on top
 * of SandboxClient.
 */
export class WorkspaceExecutionEnv {
  private generation?: number;
  public readonly workspaceId: string;
  private readonly defaultCapability: string;

  constructor(
    private readonly client: SandboxClient,
    workspaceId: string,
    defaultCapability = "coding"
  ) {
    this.workspaceId = validateSafeId(workspaceId, "workspaceId");
    this.defaultCapability = validateSafeId(defaultCapability, "defaultCapability");
  }

  get workspaceGeneration(): number | undefined {
    return this.generation;
  }

  async exec(command: string, opts: ExecutionEnvExecOptions = {}): Promise<ExecutionEnvExecResult> {
    const res = await this.client.execInWorkspace(this.workspaceId, {
      command,
      capability: opts.capability ?? this.defaultCapability,
      cwd: opts.cwd ?? "/mnt/user-data",
      timeout_seconds: opts.timeoutSeconds,
    });
    this.generation = res.workspace_generation;
    return {
      stdout: res.result.stdout,
      stderr: res.result.stderr,
      exitCode: res.result.exit_code,
      workspaceGeneration: res.workspace_generation,
    };
  }

  async readFile(relPath: string, startLine = 1, endLine?: number): Promise<string> {
    const clean = validateWorkspaceRelPath(relPath);
    if (clean === ".") {
      throw new Error("readFile requires a file path under /mnt/user-data");
    }
    const b64 = toBase64(clean);
    const start = Math.max(1, Math.floor(startLine));
    const end = endLine && endLine >= start ? Math.floor(endLine) : start + 199;
    const out = await this.exec(
      `set -e; p=$(printf '%s' '${b64}' | base64 -d); root=$(realpath /mnt/user-data); target=$(realpath "/mnt/user-data/$p"); case "$target" in "$root"/*) ;; *) echo 'symlink escape blocked' >&2; exit 2 ;; esac; sed -n '${start},${end}p' "$target"`
    );
    if (out.exitCode !== 0) {
      throw new Error(`readFile failed (${out.exitCode}): ${out.stderr}`);
    }
    return out.stdout;
  }

  async writeFile(relPath: string, content: string): Promise<void> {
    const clean = validateWorkspaceRelPath(relPath);
    if (clean === ".") {
      throw new Error("writeFile requires a file path under /mnt/user-data");
    }
    const encodedBytes = new TextEncoder().encode(content);
    if (encodedBytes.length > MAX_WRITE_BYTES) {
      throw new Error(`content exceeds ${MAX_WRITE_BYTES} bytes single-write limit`);
    }
    const b64Path = toBase64(clean);
    const b64Content = toBase64(content);
    const pyHelper = [
      "import base64,os,secrets,stat,sys",
      'rel=os.environ["SBX_REL"]',
      'data=base64.b64decode(os.environ["SBX_B64"])',
      'parts=[s for s in rel.split("/") if s and s!="."]',
      'if not parts or any(s==".." for s in parts): sys.exit(2)',
      'dfd=os.open("/mnt/user-data",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)',
      "try:",
      " for seg in parts[:-1]:",
      "  try: os.mkdir(seg,0o755,dir_fd=dfd)",
      "  except FileExistsError: pass",
      "  nfd=os.open(seg,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=dfd)",
      "  os.close(dfd); dfd=nfd",
      " leaf=parts[-1]",
      " try:",
      "  st=os.lstat(leaf,dir_fd=dfd)",
      "  if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode): sys.exit(2)",
      " except FileNotFoundError: pass",
      ' tmp=".sbxtmp."+secrets.token_hex(8)',
      " fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644,dir_fd=dfd)",
      " try:",
      '  with os.fdopen(fd,"wb") as f:',
      "   f.write(data); f.flush(); os.fsync(f.fileno())",
      "  os.replace(tmp,leaf,src_dir_fd=dfd,dst_dir_fd=dfd)",
      " except Exception:",
      "  try: os.unlink(tmp,dir_fd=dfd)",
      "  except OSError: pass",
      "  raise",
      "finally:",
      " os.close(dfd)",
    ].join("\n");
    const out = await this.exec(
      `set -ef; command -v python3 >/dev/null 2>&1 || { echo 'python3 required for atomic O_NOFOLLOW write' >&2; exit 2; }; p=$(printf '%s' '${b64Path}' | base64 -d); SBX_REL="$p" SBX_B64='${b64Content}' python3 -c '${pyHelper}'`
    );
    if (out.exitCode !== 0) {
      throw new Error(`writeFile failed (${out.exitCode}): ${out.stderr}`);
    }
  }

  async grep(pattern: string, relPath = ".", maxMatches = 50): Promise<string[]> {
    const clean = relPath.trim() === "" || relPath.trim() === "." ? "." : validateWorkspaceRelPath(relPath);
    const b64Pat = toBase64(pattern);
    const b64Path = toBase64(clean);
    const cap = Math.max(1, Math.min(200, Math.floor(maxMatches)));
    const out = await this.exec(
      `set -e; pat=$(printf '%s' '${b64Pat}' | base64 -d); p=$(printf '%s' '${b64Path}' | base64 -d); root=$(realpath /mnt/user-data); target=$(realpath "/mnt/user-data/$p"); case "$target" in "$root"|"$root"/*) ;; *) echo 'symlink escape blocked' >&2; exit 2 ;; esac; exec 3>&1; rc=$( { { grep -rnF -m ${cap} -- "$pat" "$target" 3>&- || printf '%s\\n' $? >&4; } | head -n ${cap} >&3; } 4>&1 ); if [ -z "$rc" ] || [ "$rc" = "1" ] || [ "$rc" = "141" ]; then exit 0; else exit "$rc"; fi`
    );
    if (out.exitCode !== 0) {
      throw new Error(`grep failed (${out.exitCode}): ${out.stderr}`);
    }
    return out.stdout.split("\n").filter(Boolean);
  }
}
