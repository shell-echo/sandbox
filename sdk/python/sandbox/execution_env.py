"""WorkspaceExecutionEnv adapter for Python Agent Harnesses (ADR 0058).

Provides symlink-confined file operations (read_file, write_file, grep),
bounded workspace shell execution (exec), and snapshot-based file diff
inspection (changes) on top of SandboxClient.
"""

from __future__ import annotations

import base64
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from .client import SandboxClient

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_WRITE_BYTES = 20 * 1024  # 20 KiB raw (~27 KiB base64, safely under 32 KiB /exec limit)


def _validate_id(raw: str, field: str) -> str:
    val = raw.strip()
    if not val or val in (".", "..") or not _SAFE_ID_RE.match(val):
        raise ValueError(f"invalid {field}: {raw!r}")
    return val


def _validate_rel_path(rel_path: str) -> str:
    p = rel_path.strip()
    if p.startswith("/mnt/user-data/"):
        p = p[len("/mnt/user-data/") :]
    elif p == "/mnt/user-data":
        p = "."
    if not p or p.startswith("/") or ".." in p.split("/") or "\x00" in p or "\n" in p or "\r" in p:
        raise ValueError(f"unsafe workspace relative path: {rel_path!r}")
    return p


@dataclass(frozen=True)
class ExecOutput:
    stdout: str
    stderr: str
    exit_code: int
    workspace_generation: int


class WorkspaceExecutionEnv:
    """Ergonomic ExecutionEnv wrapper bound to one Composable Workspace."""

    def __init__(
        self,
        client: SandboxClient,
        workspace_id: str,
        capability: str = "coding",
    ) -> None:
        self._client = client
        self._workspace_id = _validate_id(workspace_id, "workspace_id")
        self._capability = _validate_id(capability, "capability")
        self._generation: Optional[int] = None

    @property
    def workspace_id(self) -> str:
        return self._workspace_id

    @property
    def generation(self) -> Optional[int]:
        return self._generation

    def exec(
        self,
        command: str,
        *,
        cwd: str = "/mnt/user-data",
        timeout_seconds: Optional[int] = None,
        capability: Optional[str] = None,
    ) -> ExecOutput:
        res = self._client.exec_in_workspace(
            self._workspace_id,
            command,
            capability=capability or self._capability,
            cwd=cwd,
            timeout_seconds=timeout_seconds,
        )
        self._generation = res.workspace_generation
        return ExecOutput(
            stdout=res.result.stdout,
            stderr=res.result.stderr,
            exit_code=res.result.exit_code,
            workspace_generation=res.workspace_generation,
        )

    def read_file(
        self,
        rel_path: str,
        *,
        start_line: int = 1,
        end_line: Optional[int] = None,
    ) -> str:
        clean = _validate_rel_path(rel_path)
        if clean == ".":
            raise ValueError("read_file requires a file path under /mnt/user-data")
        b64 = base64.b64encode(clean.encode("utf-8")).decode("ascii")
        start = max(1, int(start_line))
        end = int(end_line) if end_line is not None and int(end_line) >= start else start + 199
        cmd = (
            f"set -e; p=$(printf '%s' '{b64}' | base64 -d); "
            f"root=$(realpath /mnt/user-data); target=$(realpath \"/mnt/user-data/$p\"); "
            f"case \"$target\" in \"$root\"/*) ;; *) echo 'symlink escape blocked' >&2; exit 2 ;; esac; "
            f"sed -n '{start},{end}p' \"$target\""
        )
        out = self.exec(cmd)
        if out.exit_code != 0:
            raise RuntimeError(f"read_file failed ({out.exit_code}): {out.stderr}")
        return out.stdout

    def write_file(self, rel_path: str, content: str) -> None:
        clean = _validate_rel_path(rel_path)
        if clean == ".":
            raise ValueError("write_file requires a file path under /mnt/user-data")
        raw_bytes = content.encode("utf-8")
        if len(raw_bytes) > _MAX_WRITE_BYTES:
            raise ValueError(f"content exceeds {_MAX_WRITE_BYTES} bytes single-write limit")
        b64_p = base64.b64encode(clean.encode("utf-8")).decode("ascii")
        b64_c = base64.b64encode(raw_bytes).decode("ascii")
        py_helper = (
            "import base64,os,secrets,stat,sys\n"
            "rel=os.environ[\"SBX_REL\"]\n"
            "data=base64.b64decode(os.environ[\"SBX_B64\"])\n"
            "parts=[s for s in rel.split(\"/\") if s and s!=\".\"]\n"
            "if not parts or any(s==\"..\" for s in parts): sys.exit(2)\n"
            "dfd=os.open(\"/mnt/user-data\",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)\n"
            "try:\n"
            " for seg in parts[:-1]:\n"
            "  try: os.mkdir(seg,0o755,dir_fd=dfd)\n"
            "  except FileExistsError: pass\n"
            "  nfd=os.open(seg,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=dfd)\n"
            "  os.close(dfd); dfd=nfd\n"
            " leaf=parts[-1]\n"
            " try:\n"
            "  st=os.lstat(leaf,dir_fd=dfd)\n"
            "  if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode): sys.exit(2)\n"
            " except FileNotFoundError: pass\n"
            " tmp=\".sbxtmp.\"+secrets.token_hex(8)\n"
            " fd=os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644,dir_fd=dfd)\n"
            " try:\n"
            "  with os.fdopen(fd,\"wb\") as f:\n"
            "   f.write(data); f.flush(); os.fsync(f.fileno())\n"
            "  os.replace(tmp,leaf,src_dir_fd=dfd,dst_dir_fd=dfd)\n"
            " except Exception:\n"
            "  try: os.unlink(tmp,dir_fd=dfd)\n"
            "  except OSError: pass\n"
            "  raise\n"
            "finally:\n"
            " os.close(dfd)"
        )
        cmd = (
            f"set -ef; command -v python3 >/dev/null 2>&1 || {{ echo 'python3 required for atomic O_NOFOLLOW write' >&2; exit 2; }}; "
            f"p=$(printf '%s' '{b64_p}' | base64 -d); "
            f"SBX_REL=\"$p\" SBX_B64='{b64_c}' python3 -c '{py_helper}'"
        )
        out = self.exec(cmd)
        if out.exit_code != 0:
            raise RuntimeError(f"write_file failed ({out.exit_code}): {out.stderr}")

    def grep(self, pattern: str, *, rel_path: str = ".", max_matches: int = 50) -> List[str]:
        clean = "." if rel_path.strip() in ("", ".") else _validate_rel_path(rel_path)
        b64_pat = base64.b64encode(pattern.encode("utf-8")).decode("ascii")
        b64_p = base64.b64encode(clean.encode("utf-8")).decode("ascii")
        cap = max(1, min(int(max_matches), 200))
        cmd = (
            f"set -e; pat=$(printf '%s' '{b64_pat}' | base64 -d); "
            f"p=$(printf '%s' '{b64_p}' | base64 -d); "
            f"root=$(realpath /mnt/user-data); target=$(realpath \"/mnt/user-data/$p\"); "
            f"case \"$target\" in \"$root\"|\"$root\"/*) ;; *) echo 'symlink escape blocked' >&2; exit 2 ;; esac; "
            f"exec 3>&1; rc=$( {{ {{ grep -rnF -m {cap} -- \"$pat\" \"$target\" 3>&- || printf '%s\\n' $? >&4; }} | head -n {cap} >&3; }} 4>&1 ); "
            f"if [ -z \"$rc\" ] || [ \"$rc\" = \"1\" ] || [ \"$rc\" = \"141\" ]; then exit 0; else exit \"$rc\"; fi"
        )
        out = self.exec(cmd)
        if out.exit_code != 0:
            raise RuntimeError(f"grep failed ({out.exit_code}): {out.stderr}")
        return [line for line in out.stdout.splitlines() if line]

    def changes(self, *, baseline_snapshot_id: Optional[str] = None) -> Dict[str, Any]:
        ws_seg = urllib.parse.quote(self._workspace_id, safe="")
        query = ""
        if baseline_snapshot_id is not None and baseline_snapshot_id.strip():
            snap_id = _validate_id(baseline_snapshot_id, "baseline_snapshot_id")
            query = "?" + urllib.parse.urlencode({"baseline_snapshot_id": snap_id})
        return self._client._request(
            "GET", f"/composable/workspaces/{ws_seg}/changes{query}"
        )
