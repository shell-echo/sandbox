"""Zero-dependency HTTP client, session wrapper, and lifecycle manager for sandbox."""

from __future__ import annotations

import base64
import binascii
import dataclasses
import errno
import hashlib
import json
import posixpath
import re
import shlex
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterator, Sequence
from typing import Any

WORKSPACE_ROOTS = (
    "/mnt/user-data/workspace",
    "/mnt/user-data/uploads",
    "/mnt/user-data/outputs",
)
NATIVE_FILE_ROOTS = (
    "/mnt/user-data",
    "/mnt/projected",
)

# Local /instances/:id/exec bounds (instance/exec.go):
# MaxExecCommandBytes = 32 KiB, MaxExecOutputBytes = 256 KiB, MaxExecTimeout = 300s.
MAX_EXEC_TIMEOUT_SECONDS = 300
_WRITE_CHUNK_RAW_BYTES = 16 * 1024  # 16 KiB raw -> ~21.8 KiB base64 (< 32 KiB command limit)
_READ_CHUNK_RAW_BYTES = 128 * 1024  # 128 KiB raw -> ~171 KiB base64 (< 256 KiB stdout limit)
DEFAULT_MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
MAX_FILE_TRANSFER_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_ARCHIVE_FILES = 2048
DEFAULT_FILE_TRANSFER_TIMEOUT = 120.0
_MAX_ARCHIVE_DOWNLOAD_WIRE_BYTES = MAX_FILE_TRANSFER_BYTES + 16 * 1024 * 1024
_REPLACE_DIR_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_PROJECTED_MOUNT_SEGMENT_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,31}\Z")
_MAX_REPLACE_DIRS = 16


def normalize_workspace_path(path: str, allowed_roots: tuple[str, ...] = WORKSPACE_ROOTS) -> str:
    """Resolve and confine a sandbox workspace path under allowed_roots."""
    if not path or "\x00" in path:
        raise ValueError("path must be a non-empty string without null bytes")
    normalized = posixpath.normpath(path)
    if not any(normalized == root or normalized.startswith(root + "/") for root in allowed_roots):
        raise ValueError(f"path {path!r} escapes allowed workspace roots {allowed_roots}")
    return normalized


def _is_native_file_path(path: str, *, allow_root: bool = False) -> bool:
    if not isinstance(path, str) or not path or "\x00" in path or "\r" in path or "\n" in path:
        return False
    if not path.startswith("/"):
        return False
    if any(seg == ".." for seg in path.split("/")):
        return False
    normalized = posixpath.normpath(path)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    for root in NATIVE_FILE_ROOTS:
        if normalized.startswith(root + "/"):
            return True
        if allow_root and normalized == root:
            return True
    # Also allow operator-configured single-segment /mnt/<name> projected mounts
    # (matching server-side instance.ValidateProjectedMountPath).
    if normalized.startswith("/mnt/"):
        rest = normalized[len("/mnt/") :]
        seg, sep, sub = rest.partition("/")
        if _PROJECTED_MOUNT_SEGMENT_RE.fullmatch(seg):
            if sep == "":
                return allow_root
            if sub != "":
                return True
    return False


def _validate_native_file_path(path: str, *, allow_root: bool = False) -> str:
    if not isinstance(path, str) or not path or "\x00" in path or "\r" in path or "\n" in path:
        raise ValueError("path must be a non-empty string without NUL or newline bytes")
    if not path.startswith("/"):
        raise ValueError(f"path must be absolute: {path!r}")
    if any(seg == ".." for seg in path.split("/")):
        raise ValueError(f"path traversal segment '..' rejected: {path!r}")
    normalized = posixpath.normpath(path)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    if not _is_native_file_path(normalized, allow_root=allow_root):
        raise ValueError(
            f"path {path!r} must be {'under or equal to' if allow_root else 'strictly under'} "
            "/mnt/user-data or a /mnt/<name> projected mount"
        )
    return normalized


def _validate_replace_dirs(replace: Sequence[str] | None) -> tuple[str, ...]:
    if replace is None:
        return ()
    if isinstance(replace, (str, bytes)):
        raise ValueError("replace must be a sequence of directory names, not a string")
    result: list[str] = []
    for item in replace:
        if not isinstance(item, str) or item in (".", "..") or "/" in item or not _REPLACE_DIR_RE.fullmatch(item):
            raise ValueError(f"invalid replace directory name: {item!r}")
        if item not in result:
            result.append(item)
    if len(result) > _MAX_REPLACE_DIRS:
        raise ValueError(f"replace cannot exceed {_MAX_REPLACE_DIRS} entries")
    return tuple(result)


def _validate_file_mode(mode: int | str | None) -> str | None:
    if mode is None:
        return None
    if isinstance(mode, bool):
        raise ValueError(f"invalid file mode: {mode!r}")
    if isinstance(mode, int):
        val = mode
    elif isinstance(mode, str):
        trimmed = mode.strip()
        if not trimmed or not re.fullmatch(r"0?[0-7]{3,4}", trimmed):
            raise ValueError(f"invalid octal file mode: {mode!r}")
        val = int(trimmed, 8)
    else:
        raise ValueError(f"invalid file mode: {mode!r}")
    if val < 0 or val > 0o777:
        raise ValueError(f"file mode must be within 0000..0777, got {mode!r}")
    return f"{val:04o}"


@dataclasses.dataclass(frozen=True)
class ExecResult:
    """Structured output of one bounded command execution."""

    stdout: str
    stderr: str
    exit_code: int


@dataclasses.dataclass(frozen=True)
class ExecOutputChunk:
    """One ordered incremental stdout/stderr chunk emitted by an async exec job."""

    seq: int
    stream: str
    data: str
    time: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ExecOutputChunk:
        return cls(
            seq=int(raw.get("seq", 0)),
            stream=str(raw.get("stream", "")),
            data=str(raw.get("data", "")),
            time=str(raw.get("time", "")),
        )


@dataclasses.dataclass(frozen=True)
class ExecJobSnapshot:
    """Point-in-time state and incremental chunks of an asynchronous exec job."""

    job_id: str
    instance_id: str
    state: str
    exit_code: int | None = None
    error: str = ""
    truncated: bool = False
    output_bytes: int = 0
    next_seq: int = 0
    started_at: str = ""
    finished_at: str | None = None
    chunks: tuple[ExecOutputChunk, ...] = ()
    workspace_id: str = ""
    workspace_generation: int = 0
    capability: str = ""
    provided_by: str = ""
    slot_id: str = ""
    auto_attached: bool = False

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ExecJobSnapshot:
        raw_chunks = raw.get("chunks") or ()
        raw_exit = raw.get("exit_code")
        ws_id = str(raw.get("workspace_id", "") or "")
        inst_id = str(raw.get("instance_id") or ws_id or "")
        return cls(
            job_id=str(raw.get("job_id", "")),
            instance_id=inst_id,
            state=str(raw.get("state", "")),
            exit_code=int(raw_exit) if raw_exit is not None else None,
            error=str(raw.get("error", "")),
            truncated=bool(raw.get("truncated", False)),
            output_bytes=int(raw.get("output_bytes", 0)),
            next_seq=int(raw.get("next_seq", 0)),
            started_at=str(raw.get("started_at", "")),
            finished_at=str(raw["finished_at"]) if raw.get("finished_at") else None,
            chunks=tuple(ExecOutputChunk.from_dict(item) for item in raw_chunks if isinstance(item, dict)),
            workspace_id=ws_id,
            workspace_generation=int(raw.get("workspace_generation", 0) or 0),
            capability=str(raw.get("capability", "") or ""),
            provided_by=str(raw.get("provided_by", "") or ""),
            slot_id=str(raw.get("slot_id", "") or ""),
            auto_attached=bool(raw.get("auto_attached", False)),
        )


@dataclasses.dataclass(frozen=True)
class FileReadResult:
    """Raw file bytes and integrity headers returned by GET .../files."""

    path: str
    data: bytes
    size_bytes: int
    sha256: str = ""
    workspace_generation: int | None = None


@dataclasses.dataclass(frozen=True)
class FileWriteResult:
    """Confirmation payload returned by PUT .../files."""

    path: str
    size_bytes: int
    sha256: str = ""
    appended: bool = False
    workspace_generation: int | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, header_generation: int | None = None) -> FileWriteResult:
        raw_gen = raw.get("workspace_generation")
        gen = int(raw_gen) if isinstance(raw_gen, int) and not isinstance(raw_gen, bool) and raw_gen > 0 else header_generation
        return cls(
            path=str(raw.get("path", "")),
            size_bytes=int(raw.get("size_bytes", 0)),
            sha256=str(raw.get("sha256", "") or ""),
            appended=bool(raw.get("appended", False)),
            workspace_generation=gen,
        )


@dataclasses.dataclass(frozen=True)
class FileDeleteResult:
    """Confirmation payload returned by DELETE .../files."""

    path: str
    deleted: bool
    workspace_generation: int | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, header_generation: int | None = None) -> FileDeleteResult:
        raw_gen = raw.get("workspace_generation")
        gen = int(raw_gen) if isinstance(raw_gen, int) and not isinstance(raw_gen, bool) and raw_gen > 0 else header_generation
        return cls(
            path=str(raw.get("path", "")),
            deleted=bool(raw.get("deleted", False)),
            workspace_generation=gen,
        )


@dataclasses.dataclass(frozen=True)
class ArchiveUploadResult:
    """Confirmation payload returned by PUT .../files/archive."""

    dest: str
    files_extracted: int
    bytes_extracted: int
    replaced: tuple[str, ...] = ()
    workspace_generation: int | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, header_generation: int | None = None) -> ArchiveUploadResult:
        raw_replaced = raw.get("replaced") or ()
        raw_gen = raw.get("workspace_generation")
        gen = int(raw_gen) if isinstance(raw_gen, int) and not isinstance(raw_gen, bool) and raw_gen > 0 else header_generation
        return cls(
            dest=str(raw.get("dest", "")),
            files_extracted=int(raw.get("files_extracted", 0)),
            bytes_extracted=int(raw.get("bytes_extracted", 0)),
            replaced=tuple(str(item) for item in raw_replaced),
            workspace_generation=gen,
        )


@dataclasses.dataclass(frozen=True)
class ArchiveDownloadResult:
    """Raw sanitized tar archive bytes returned by GET .../files/archive."""

    path: str
    data: bytes
    content_type: str = "application/x-tar"
    workspace_generation: int | None = None


@dataclasses.dataclass(frozen=True)
class ExecStreamEvent:
    """One parsed Server-Sent Event from GET /instances/:id/exec/jobs/:job_id/stream."""

    event: str
    data: ExecOutputChunk | ExecJobSnapshot
    event_id: int | None = None


@dataclasses.dataclass(frozen=True)
class CodeContextInfo:
    """Metadata for a persistent stateful code interpreter context inside an instance."""

    context_id: str
    instance_id: str
    language: str
    runtime_version: str = ""
    cwd: str = ""
    execution_count: int = 0
    created_at: str = ""
    last_used_at: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CodeContextInfo:
        return cls(
            context_id=str(raw.get("context_id", "")),
            instance_id=str(raw.get("instance_id", "")),
            language=str(raw.get("language", "python")),
            runtime_version=str(raw.get("runtime_version", "")),
            cwd=str(raw.get("cwd", "")),
            execution_count=int(raw.get("execution_count", 0)),
            created_at=str(raw.get("created_at", "")),
            last_used_at=str(raw.get("last_used_at", "")),
        )


@dataclasses.dataclass(frozen=True)
class CodeDisplayItem:
    """One rich MIME-typed output emitted by a stateful code cell."""

    mime_type: str
    data: str
    encoding: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CodeDisplayItem:
        return cls(
            mime_type=str(raw.get("mime_type", "")),
            data=str(raw.get("data", "")),
            encoding=str(raw.get("encoding", "")),
        )


@dataclasses.dataclass(frozen=True)
class CodeExecutionError:
    """Structured exception raised by a stateful code execution cell."""

    name: str
    value: str
    traceback: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CodeExecutionError:
        return cls(
            name=str(raw.get("name", "")),
            value=str(raw.get("value", "")),
            traceback=str(raw.get("traceback", "")),
        )


@dataclasses.dataclass(frozen=True)
class CodeExecutionResult:
    """Structured result returned by POST /instances/:id/code/contexts/:context_id/execute."""

    context_id: str
    instance_id: str
    execution_count: int
    stdout: str
    stderr: str
    result: str = ""
    truncated: bool = False
    timed_out: bool = False
    kernel_restarted: bool = False
    display_data: tuple[CodeDisplayItem, ...] = ()
    error: CodeExecutionError | None = None
    duration_ms: int = 0

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CodeExecutionResult:
        raw_displays = raw.get("display_data") or ()
        raw_err = raw.get("error")
        return cls(
            context_id=str(raw.get("context_id", "")),
            instance_id=str(raw.get("instance_id", "")),
            execution_count=int(raw.get("execution_count", 0)),
            stdout=str(raw.get("stdout", "")),
            stderr=str(raw.get("stderr", "")),
            result=str(raw.get("result", "")),
            truncated=bool(raw.get("truncated", False)),
            timed_out=bool(raw.get("timed_out", False)),
            kernel_restarted=bool(raw.get("kernel_restarted", False)),
            display_data=tuple(CodeDisplayItem.from_dict(item) for item in raw_displays if isinstance(item, dict)),
            error=CodeExecutionError.from_dict(raw_err) if isinstance(raw_err, dict) else None,
            duration_ms=int(raw.get("duration_ms", 0)),
        )


@dataclasses.dataclass(frozen=True)
class CodeContextDeleteResult:
    """Confirmation payload returned when deleting a stateful code context."""

    context_id: str
    deleted: bool


@dataclasses.dataclass(frozen=True)
class RecordingProfile:
    """Advertised slot recording profile from ObservationFeatures."""

    id: str
    surfaces: tuple[str, ...] = ()
    mime_type: str = "video/webm"
    codec: str = "vp8"
    seekable: bool = True
    range_requests: bool = True
    max_width: int = 1920
    max_height: int = 1080
    max_fps: int = 30
    max_duration_seconds: int = 1800
    max_bytes: int = 536870912

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RecordingProfile:
        surfaces = data.get("surfaces") or ()
        return cls(
            id=str(data.get("id", "")),
            surfaces=tuple(str(item) for item in surfaces),
            mime_type=str(data.get("mime_type", "video/webm")),
            codec=str(data.get("codec", "vp8")),
            seekable=bool(data.get("seekable", False)),
            range_requests=bool(data.get("range_requests", False)),
            max_width=int(data.get("max_width", 0)),
            max_height=int(data.get("max_height", 0)),
            max_fps=int(data.get("max_fps", 0)),
            max_duration_seconds=int(data.get("max_duration_seconds", 0)),
            max_bytes=int(data.get("max_bytes", 0)),
        )


@dataclasses.dataclass(frozen=True)
class ObservationFeatures:
    """Honest observation and live control capability flags from GET /composable/capabilities."""

    frame_capture: bool = False
    frame_formats: tuple[str, ...] = ()
    frame_surfaces: tuple[str, ...] = ()
    terminal_stream: bool = False
    webrtc: bool = False
    rfb: bool = False
    live_protocols: tuple[str, ...] = ()
    human_control: bool = False
    recording: bool = False
    recording_profiles: tuple[RecordingProfile, ...] = ()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ObservationFeatures:
        formats = data.get("frame_formats") or ()
        surfaces = data.get("frame_surfaces") or ()
        protocols = data.get("live_protocols") or ()
        raw_profiles = data.get("recording_profiles") or ()
        return cls(
            frame_capture=bool(data.get("frame_capture", False)),
            frame_formats=tuple(str(item) for item in formats),
            frame_surfaces=tuple(str(item) for item in surfaces),
            terminal_stream=bool(data.get("terminal_stream", False)),
            webrtc=bool(data.get("webrtc", False)),
            rfb=bool(data.get("rfb", False)),
            live_protocols=tuple(str(item) for item in protocols),
            human_control=bool(data.get("human_control", False)),
            recording=bool(data.get("recording", False)),
            recording_profiles=tuple(
                RecordingProfile.from_dict(p) for p in raw_profiles if isinstance(p, dict)
            ),
        )


@dataclasses.dataclass(frozen=True)
class RecordingMediaStart:
    """Monotonic media timeline anchor for a slot recording."""

    clock_id: str
    started_at: str = ""
    first_pts_ms: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RecordingMediaStart:
        return cls(
            clock_id=str(data.get("clock_id", "")),
            started_at=str(data.get("started_at", "") or ""),
            first_pts_ms=int(data.get("first_pts_ms", 0)),
        )


@dataclasses.dataclass(frozen=True)
class RecordingProgress:
    """Live or final progress counters for a slot recording."""

    media_time_ms: int = 0
    bytes_written: int = 0
    dropped_frames: int = 0
    frames_written: int = 0
    segments_committed: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RecordingProgress:
        return cls(
            media_time_ms=int(data.get("media_time_ms", 0)),
            bytes_written=int(data.get("bytes_written", 0)),
            dropped_frames=int(data.get("dropped_frames", 0)),
            frames_written=int(data.get("frames_written", 0)),
            segments_committed=int(data.get("segments_committed", 0)),
        )


@dataclasses.dataclass(frozen=True)
class RecordingMediaInfo:
    """Finalized seekable media container metadata."""

    mime_type: str
    codec: str
    width: int
    height: int
    duration_ms: int
    size_bytes: int
    seekable: bool
    keyframe_interval_ms: int

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RecordingMediaInfo:
        return cls(
            mime_type=str(data.get("mime_type", "video/webm")),
            codec=str(data.get("codec", "vp8")),
            width=int(data.get("width", 0)),
            height=int(data.get("height", 0)),
            duration_ms=int(data.get("duration_ms", 0)),
            size_bytes=int(data.get("size_bytes", 0)),
            seekable=bool(data.get("seekable", False)),
            keyframe_interval_ms=int(data.get("keyframe_interval_ms", 0)),
        )


@dataclasses.dataclass(frozen=True)
class ComposableRecording:
    """Slot-level bypass continuous recording metadata."""

    recording_id: str
    workspace_id: str
    workspace_generation: int
    capability: str
    slot_id: str
    slot_generation: int
    profile: str
    surface: str
    state: str
    playable: bool
    complete: bool
    stop_reason: str = ""
    media_start: RecordingMediaStart = dataclasses.field(
        default_factory=lambda: RecordingMediaStart(clock_id="")
    )
    progress: RecordingProgress = dataclasses.field(default_factory=RecordingProgress)
    media: RecordingMediaInfo | None = None
    etag: str = ""
    created_at: str = ""
    updated_at: str = ""
    finalized_at: str = ""
    expires_at: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComposableRecording:
        raw_start = data.get("media_start")
        raw_prog = data.get("progress")
        raw_media = data.get("media")
        return cls(
            recording_id=str(data.get("recording_id", "")),
            workspace_id=str(data.get("workspace_id", "")),
            workspace_generation=int(data.get("workspace_generation", 0)),
            capability=str(data.get("capability", "")),
            slot_id=str(data.get("slot_id", "")),
            slot_generation=int(data.get("slot_generation", 0)),
            profile=str(data.get("profile", "")),
            surface=str(data.get("surface", "")),
            state=str(data.get("state", "")),
            playable=bool(data.get("playable", False)),
            complete=bool(data.get("complete", False)),
            stop_reason=str(data.get("stop_reason", "") or ""),
            media_start=(
                RecordingMediaStart.from_dict(raw_start)
                if isinstance(raw_start, dict)
                else RecordingMediaStart(clock_id="")
            ),
            progress=(
                RecordingProgress.from_dict(raw_prog)
                if isinstance(raw_prog, dict)
                else RecordingProgress()
            ),
            media=(
                RecordingMediaInfo.from_dict(raw_media)
                if isinstance(raw_media, dict)
                else None
            ),
            etag=str(data.get("etag", "") or ""),
            created_at=str(data.get("created_at", "") or ""),
            updated_at=str(data.get("updated_at", "") or ""),
            finalized_at=str(data.get("finalized_at", "") or ""),
            expires_at=str(data.get("expires_at", "") or ""),
        )


@dataclasses.dataclass(frozen=True)
class ComposableRecordingList:
    """Paginated tenant-scoped list of workspace recordings."""

    recordings: tuple[ComposableRecording, ...]
    next_cursor: str = ""


@dataclasses.dataclass(frozen=True)
class ComposableRecordingClock:
    """Same-source media clock sample for event timeline alignment."""

    clock_id: str
    media_time_ms: int
    state: str
    sampled_at: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComposableRecordingClock:
        return cls(
            clock_id=str(data.get("clock_id", "")),
            media_time_ms=int(data.get("media_time_ms", 0)),
            state=str(data.get("state", "")),
            sampled_at=str(data.get("sampled_at", "")),
        )


@dataclasses.dataclass(frozen=True)
class ComposableRecordingDeleteResult:
    """Idempotent deletion confirmation for a slot recording."""

    recording_id: str
    state: str
    deleted: bool


@dataclasses.dataclass(frozen=True)
class ComposableRecordingVideoResponse:
    """Response from GET/HEAD /composable/recordings/{recording_id}/video."""

    status: int
    content_type: str
    content_length: int
    etag: str = ""
    content_range: str = ""
    accept_ranges: str = ""
    bytes_written: int = 0
    data: bytes = b""


@dataclasses.dataclass(frozen=True)
class ComposableCapability:
    """Declarative capability exposed by GET /composable/capabilities."""

    id: str
    adapter: str
    workspace_mount_mode: str
    web_accessible: bool
    description: str = ""
    version: str = ""
    category: str = ""
    tags: tuple[str, ...] = ()
    source: str = ""
    composite_provides: tuple[str, ...] = ()
    supported_access_modes: tuple[str, ...] = ()
    default_access_mode: str = ""
    observation_features: ObservationFeatures | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComposableCapability:
        provides = data.get("composite_provides") or ()
        modes = data.get("supported_access_modes") or ()
        tags = data.get("tags") or ()
        raw_obs = data.get("observation_features")
        obs = ObservationFeatures.from_dict(raw_obs) if isinstance(raw_obs, dict) else None
        return cls(
            id=str(data.get("id", "")),
            adapter=str(data.get("adapter", "")),
            workspace_mount_mode=str(data.get("workspace_mount_mode", "")),
            web_accessible=bool(data.get("web_accessible", False)),
            description=str(data.get("description", "")),
            version=str(data.get("version", "")),
            category=str(data.get("category", "")),
            tags=tuple(str(item) for item in tags),
            source=str(data.get("source", "")),
            composite_provides=tuple(str(item) for item in provides),
            supported_access_modes=tuple(str(item) for item in modes),
            default_access_mode=str(data.get("default_access_mode", "")),
            observation_features=obs,
        )


@dataclasses.dataclass(frozen=True)
class ComposableNetworkPolicy:
    """Operator-predefined outbound network policy exposed by GET /composable/network-policies."""

    ref: str
    mode: str = "allowlist"
    allowed_hosts: tuple[str, ...] = ()
    denied_hosts: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = ()
    allow_redirects: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComposableNetworkPolicy:
        hosts = data.get("allowed_hosts") or ()
        denied = data.get("denied_hosts") or ()
        ports = data.get("allowed_ports") or ()
        mode = str(data.get("mode", "") or "allowlist")
        return cls(
            ref=str(data.get("ref", "")),
            mode=mode,
            allowed_hosts=tuple(str(item) for item in hosts),
            denied_hosts=tuple(str(item) for item in denied),
            allowed_ports=tuple(
                int(item) for item in ports if isinstance(item, int) and not isinstance(item, bool)
            ),
            allow_redirects=bool(data.get("allow_redirects", False)),
        )


@dataclasses.dataclass(frozen=True)
class ComposableSlot:
    """State of a single capability slot attached to a composable workspace."""

    capability: str
    slot_id: str
    state: str
    web_accessible: bool
    created_at: str
    access_mode: str = ""
    slot_generation: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComposableSlot:
        return cls(
            capability=str(data.get("capability", "")),
            slot_id=str(data.get("slot_id", "")),
            state=str(data.get("state", "")),
            web_accessible=bool(data.get("web_accessible", False)),
            created_at=str(data.get("created_at", "")),
            access_mode=str(data.get("access_mode", "")),
            slot_generation=int(data.get("slot_generation", 0)),
        )


@dataclasses.dataclass(frozen=True)
class SlotFrameResult:
    """Single keyframe captured from GET /composable/workspaces/:id/slots/:slot/frame."""

    data: bytes
    content_type: str
    format: str
    generation: int
    slot_generation: int
    frame_seq: int
    captured_at: str
    etag: str | None = None
    not_modified: bool = False
    surface: str = ""
    width: int = 0
    height: int = 0
    target_id: str | None = None


@dataclasses.dataclass(frozen=True)
class ComposableWorkspace:
    """Composable workspace snapshot with monotonic generation and optional ETag."""

    id: str
    generation: int
    state: str
    slots: tuple[ComposableSlot, ...]
    created_at: str
    updated_at: str
    etag: str | None = None
    network_policy_ref: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, etag: str | None = None) -> ComposableWorkspace:
        raw_slots = data.get("slots") or ()
        pol = data.get("network_policy_ref")
        return cls(
            id=str(data.get("id", "")),
            generation=int(data.get("generation", 0)),
            state=str(data.get("state", "")),
            slots=tuple(ComposableSlot.from_dict(slot) for slot in raw_slots if isinstance(slot, dict)),
            created_at=str(data.get("created_at", "")),
            updated_at=str(data.get("updated_at", "")),
            etag=etag,
            network_policy_ref=str(pol) if pol else None,
        )


@dataclasses.dataclass(frozen=True)
class ComposableGrant:
    """Short-lived one-time browser grant issued for a web-accessible slot."""

    grant_id: str
    grant_token: str = dataclasses.field(repr=False)
    origin: str = ""
    redeem_url: str = ""
    expires_at: str = ""
    access_mode: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComposableGrant:
        return cls(
            grant_id=str(data.get("grant_id", "")),
            grant_token=str(data.get("grant_token", "")),
            origin=str(data.get("origin", "")),
            redeem_url=str(data.get("redeem_url", "")),
            expires_at=str(data.get("expires_at", "")),
            access_mode=str(data.get("access_mode", "")),
        )


@dataclasses.dataclass(frozen=True)
class ComposableSlotDetachResult:
    """Confirmation payload returned when detaching a workspace slot."""

    workspace_id: str
    capability: str


@dataclasses.dataclass(frozen=True)
class ComposableWorkspaceDeleteResult:
    """Confirmation payload returned when destroying a workspace."""

    id: str


@dataclasses.dataclass(frozen=True)
class ComposableGrantRevokeResult:
    """Confirmation payload returned when revoking a browser grant."""

    grant_id: str
    revoked: bool


@dataclasses.dataclass(frozen=True)
class ComposableLiveConnection:
    """Short-lived, single-use live stream connection grant compatible with SandboxViewer.fromGrant()."""

    connection_id: str
    workspace_id: str
    workspace_generation: int
    slot: str
    slot_generation: int
    protocol_profile: str
    access_mode: str
    gateway_uri: str
    connection_ticket: str = dataclasses.field(repr=False)
    expires_at: str = ""
    control_lease_id: str | None = None
    control_fence: int | None = None
    control_lease_expires_at: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComposableLiveConnection:
        lease_id = data.get("control_lease_id")
        fence = data.get("control_fence")
        lease_exp = data.get("control_lease_expires_at")
        return cls(
            connection_id=str(data.get("connection_id", "")),
            workspace_id=str(data.get("workspace_id", "")),
            workspace_generation=int(data.get("workspace_generation", 0)),
            slot=str(data.get("slot", "")),
            slot_generation=int(data.get("slot_generation", 0)),
            protocol_profile=str(data.get("protocol_profile", "")),
            access_mode=str(data.get("access_mode", "")),
            gateway_uri=str(data.get("gateway_uri", "")),
            connection_ticket=str(data.get("connection_ticket", "")),
            expires_at=str(data.get("expires_at", "")),
            control_lease_id=str(lease_id) if lease_id else None,
            control_fence=int(fence) if fence is not None and int(fence) > 0 else None,
            control_lease_expires_at=str(lease_exp) if lease_exp else None,
        )


@dataclasses.dataclass(frozen=True)
class ComposableConnectionRevokeResult:
    """Confirmation payload returned when revoking a live connection."""

    connection_id: str
    revoked: bool


@dataclasses.dataclass(frozen=True)
class ComposableControlLease:
    """Exclusive short-TTL ControlLease with monotonic fencing token for one live slot."""

    control_lease_id: str
    workspace_id: str
    workspace_generation: int
    slot: str
    slot_generation: int
    holder_subject: str
    control_fence: int
    acquired_at: str
    expires_at: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComposableControlLease:
        return cls(
            control_lease_id=str(data.get("control_lease_id", "")),
            workspace_id=str(data.get("workspace_id", "")),
            workspace_generation=int(data.get("workspace_generation", 0)),
            slot=str(data.get("slot", "")),
            slot_generation=int(data.get("slot_generation", 0)),
            holder_subject=str(data.get("holder_subject", "")),
            control_fence=int(data.get("control_fence", 0)),
            acquired_at=str(data.get("acquired_at", "")),
            expires_at=str(data.get("expires_at", "")),
        )


@dataclasses.dataclass(frozen=True)
class ComposableControlLeaseReleaseResult:
    """Confirmation payload returned when releasing a ControlLease."""

    control_lease_id: str
    released: bool


@dataclasses.dataclass(frozen=True)
class ComposableSnapshot:
    """Immutable point-in-time snapshot of a composable workspace."""

    snapshot_id: str
    workspace_id: str
    workspace_generation: int
    sha256: str
    archive_bytes: int
    expanded_bytes: int
    entry_count: int
    created_at: str = ""
    name: str = ""
    description: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ComposableSnapshot:
        return cls(
            snapshot_id=str(raw.get("snapshot_id", "")),
            workspace_id=str(raw.get("workspace_id", "")),
            workspace_generation=int(raw.get("workspace_generation", 0)),
            sha256=str(raw.get("sha256", "")),
            archive_bytes=int(raw.get("archive_bytes", 0)),
            expanded_bytes=int(raw.get("expanded_bytes", 0)),
            entry_count=int(raw.get("entry_count", 0)),
            created_at=str(raw.get("created_at", "")),
            name=str(raw.get("name", "")),
            description=str(raw.get("description", "")),
        )


@dataclasses.dataclass(frozen=True)
class ComposableSnapshotDeleteResult:
    """Confirmation payload returned when deleting a workspace snapshot."""

    snapshot_id: str
    deleted: bool


@dataclasses.dataclass(frozen=True)
class ComposableEnsureResult:
    """Outcome of an idempotent plug-and-play capability ensure call."""

    workspace_id: str
    workspace_generation: int
    requested_capability: str
    provided_by: str
    reused: bool
    slot: ComposableSlot
    etag: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, etag: str | None = None) -> ComposableEnsureResult:
        raw_slot = raw.get("slot")
        return cls(
            workspace_id=str(raw.get("workspace_id", "")),
            workspace_generation=int(raw.get("workspace_generation", 0)),
            requested_capability=str(raw.get("requested_capability", "")),
            provided_by=str(raw.get("provided_by", "")),
            reused=bool(raw.get("reused", False)),
            slot=ComposableSlot.from_dict(raw_slot if isinstance(raw_slot, dict) else {}),
            etag=etag,
        )


@dataclasses.dataclass(frozen=True)
class WorkspaceCodeContextInfo:
    """Metadata for a stateful Python code context hosted inside a composable workspace."""

    context_id: str
    workspace_id: str
    workspace_generation: int
    capability: str
    provided_by: str
    slot_id: str
    language: str
    auto_attached: bool = False
    runtime_version: str = ""
    cwd: str = ""
    execution_count: int = 0
    created_at: str = ""
    last_used_at: str = ""
    etag: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, etag: str | None = None) -> WorkspaceCodeContextInfo:
        return cls(
            context_id=str(raw.get("context_id", "")),
            workspace_id=str(raw.get("workspace_id", "")),
            workspace_generation=int(raw.get("workspace_generation", 0)),
            capability=str(raw.get("capability", "")),
            provided_by=str(raw.get("provided_by", "")),
            slot_id=str(raw.get("slot_id", "")),
            language=str(raw.get("language", "python")),
            auto_attached=bool(raw.get("auto_attached", False)),
            runtime_version=str(raw.get("runtime_version", "")),
            cwd=str(raw.get("cwd", "")),
            execution_count=int(raw.get("execution_count", 0)),
            created_at=str(raw.get("created_at", "")),
            last_used_at=str(raw.get("last_used_at", "")),
            etag=etag,
        )


@dataclasses.dataclass(frozen=True)
class WorkspaceCodeExecutionResult:
    """Structured result from POST /composable/workspaces/:id/code/contexts/:context_id/execute."""

    context_id: str
    workspace_id: str
    capability: str
    provided_by: str
    slot_id: str
    execution_count: int
    stdout: str
    stderr: str
    result: str = ""
    truncated: bool = False
    timed_out: bool = False
    kernel_restarted: bool = False
    display_data: tuple[CodeDisplayItem, ...] = ()
    error: CodeExecutionError | None = None
    duration_ms: int = 0

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WorkspaceCodeExecutionResult:
        raw_displays = raw.get("display_data") or ()
        raw_err = raw.get("error")
        return cls(
            context_id=str(raw.get("context_id", "")),
            workspace_id=str(raw.get("workspace_id", "")),
            capability=str(raw.get("capability", "")),
            provided_by=str(raw.get("provided_by", "")),
            slot_id=str(raw.get("slot_id", "")),
            execution_count=int(raw.get("execution_count", 0)),
            stdout=str(raw.get("stdout", "")),
            stderr=str(raw.get("stderr", "")),
            result=str(raw.get("result", "")),
            truncated=bool(raw.get("truncated", False)),
            timed_out=bool(raw.get("timed_out", False)),
            kernel_restarted=bool(raw.get("kernel_restarted", False)),
            display_data=tuple(CodeDisplayItem.from_dict(item) for item in raw_displays if isinstance(item, dict)),
            error=CodeExecutionError.from_dict(raw_err) if isinstance(raw_err, dict) else None,
            duration_ms=int(raw.get("duration_ms", 0)),
        )


@dataclasses.dataclass(frozen=True)
class ComposableWorkspaceExecResult:
    """Result of auto-routed command execution inside a composable workspace."""

    workspace_id: str
    workspace_generation: int
    capability: str
    provided_by: str
    slot_id: str
    auto_attached: bool
    result: ExecResult
    etag: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any], *, etag: str | None = None) -> ComposableWorkspaceExecResult:
        raw_res = raw.get("result")
        res_dict = raw_res if isinstance(raw_res, dict) else {}
        return cls(
            workspace_id=str(raw.get("workspace_id", "")),
            workspace_generation=int(raw.get("workspace_generation", 0)),
            capability=str(raw.get("capability", "")),
            provided_by=str(raw.get("provided_by", "")),
            slot_id=str(raw.get("slot_id", "")),
            auto_attached=bool(raw.get("auto_attached", False)),
            result=ExecResult(
                stdout=str(res_dict.get("stdout", "")),
                stderr=str(res_dict.get("stderr", "")),
                exit_code=int(res_dict.get("exit_code", 0)),
            ),
            etag=etag,
        )


_CAPABILITY_ID_RE = re.compile(r"\A[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?\Z")
_SAFE_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9._-]+\Z")
_VALID_ACCESS_MODES = ("view", "control")


def _validate_access_mode(access_mode: str | None) -> str | None:
    if access_mode is None:
        return None
    if not isinstance(access_mode, str) or access_mode not in _VALID_ACCESS_MODES:
        raise ValueError(f"access_mode must be 'view' or 'control', got {access_mode!r}")
    return access_mode


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _validate_path_segment(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value or value in (".", "..") or not _SAFE_SEGMENT_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a safe single path segment (not '.', '..', or containing slashes)")
    return value


def _validate_capability_id(value: str, field_name: str = "capability") -> str:
    if not isinstance(value, str) or not _CAPABILITY_ID_RE.fullmatch(value):
        raise ValueError(f"{field_name} must match ^[a-z](?:[a-z0-9-]{{0,30}}[a-z0-9])?$")
    return value


def _unwrap_envelope(payload: Any, *, status: int = 200) -> Any:
    if isinstance(payload, dict):
        success = payload.get("success")
        if success is False:
            msg = str(payload.get("message") or payload.get("code") or "request failed")
            raise SandboxError(status, msg, payload=payload)
        if "data" in payload and (
            success is True
            or set(payload.keys()) <= {"code", "message", "success", "data", "time", "latency"}
        ):
            return payload["data"]
    return payload


def _validate_positive_generation(value: int | None, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field_name} must be a positive integer")
    return value


def _format_if_match(value: str | int | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("if_match must be a non-empty ETag string or positive integer")
    if isinstance(value, int):
        if value <= 0:
            raise ValueError("if_match generation must be a positive integer")
        return f'"{value}"'
    if isinstance(value, str):
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("if_match must be a non-empty string")
        return trimmed
    raise ValueError("if_match must be a non-empty ETag string or positive integer")


class SandboxError(RuntimeError):
    """Raised when sandbox rejects or fails an API call."""

    def __init__(self, status: int, message: str, payload: Any = None) -> None:
        super().__init__(f"sandbox HTTP {status}: {message}")
        self.status = status
        self.payload = payload

    @property
    def code(self) -> str | None:
        if isinstance(self.payload, dict):
            code = self.payload.get("code")
            if isinstance(code, str) and code:
                return code
            err_obj = self.payload.get("error")
            if isinstance(err_obj, dict):
                nested = err_obj.get("code")
                if isinstance(nested, str) and nested:
                    return nested
        return None


def _is_file_transfer_unsupported(exc: SandboxError) -> bool:
    """Return True when a SandboxError indicates a legacy server lacking /files* endpoints."""
    if exc.status in (405, 501):
        return True
    if exc.code == "instance.unsupported":
        return True
    if exc.status == 404:
        return exc.code not in ("instance.file_not_found", "instance.not_found", "instance_not_found")
    return False


def _is_exec_job_unsupported(exc: SandboxError) -> bool:
    """Return True when a SandboxError indicates a legacy server lacking async exec job endpoints."""
    if exc.status in (405, 501):
        return True
    if exc.code == "instance.unsupported":
        return True
    if exc.status == 404:
        return exc.code not in ("instance.not_found", "instance_not_found")
    return False


def _map_file_transfer_error(exc: SandboxError, path: str) -> Exception | None:
    """Map native file API SandboxError responses onto standard Python OS exceptions."""
    code = exc.code
    msg = str(exc)
    if exc.status == 404 and code == "instance.file_not_found":
        return FileNotFoundError(errno.ENOENT, msg, path)
    if exc.status == 409 and code == "instance.file_is_directory":
        return IsADirectoryError(errno.EISDIR, msg, path)
    if exc.status == 403 and code not in ("system.forbidden", "forbidden", "unauthorized", "system.unauthorized"):
        return PermissionError(errno.EACCES, msg, path)
    if exc.status == 413 or code == "system.payload_too_large":
        return OSError(errno.EFBIG, msg, path)
    return None


def _parse_header_generation(headers: dict[str, str]) -> int | None:
    raw = headers.get("x-sandbox-workspace-generation", "").strip()
    if raw.isdigit():
        val = int(raw)
        if val > 0:
            return val
    return None


def _build_ssl_context(
    *,
    ca_file: str | None = None,
    client_cert_file: str | None = None,
    client_key_file: str | None = None,
) -> ssl.SSLContext:
    ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if client_cert_file:
        ctx.load_cert_chain(certfile=client_cert_file, keyfile=client_key_file)
    return ctx


class SandboxClient:
    """Thin HTTP client for sandbox APIs."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8080",
        api_token: str | None = None,
        timeout: float = 30.0,
        allow_insecure_http: bool = False,
        *,
        ca_file: str | None = None,
        client_cert_file: str | None = None,
        client_key_file: str | None = None,
    ) -> None:
        endpoint = endpoint.strip().rstrip("/")
        parsed = urllib.parse.urlparse(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"invalid sandbox endpoint: {endpoint!r}")
        token = api_token.strip() if api_token else None
        if token and parsed.scheme == "http" and not allow_insecure_http:
            host = (parsed.hostname or "").lower()
            is_loopback = host in ("localhost", "127.0.0.1", "::1")
            if not is_loopback:
                try:
                    import ipaddress
                    is_loopback = ipaddress.ip_address(host).is_loopback
                except ValueError:
                    is_loopback = False
            if not is_loopback:
                raise ValueError(
                    "refusing to send api_token over non-loopback plaintext http:// "
                    "(use https:// or pass allow_insecure_http=True)"
                )

        resolved_ca = ca_file.strip() if isinstance(ca_file, str) and ca_file.strip() else None
        resolved_cert = (
            client_cert_file.strip()
            if isinstance(client_cert_file, str) and client_cert_file.strip()
            else None
        )
        resolved_key = (
            client_key_file.strip()
            if isinstance(client_key_file, str) and client_key_file.strip()
            else None
        )
        if resolved_key and not resolved_cert:
            raise ValueError("client_key_file requires client_cert_file")
        if resolved_ca or resolved_cert or resolved_key:
            if parsed.scheme != "https":
                raise ValueError(
                    "TLS/mTLS options (ca_file, client_cert_file, client_key_file) require an https:// endpoint"
                )
            self._ssl_context: ssl.SSLContext | None = _build_ssl_context(
                ca_file=resolved_ca,
                client_cert_file=resolved_cert,
                client_key_file=resolved_key,
            )
            self._no_redirect_opener = urllib.request.build_opener(
                _NoRedirectHandler(),
                urllib.request.HTTPSHandler(context=self._ssl_context),
            )
            self._redirect_opener: urllib.request.OpenerDirector | None = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=self._ssl_context),
            )
        else:
            self._ssl_context = None
            self._no_redirect_opener = _NO_REDIRECT_OPENER
            self._redirect_opener = None

        self.endpoint = endpoint
        self.api_token = token
        self.timeout = timeout
        self.ca_file = resolved_ca
        self.client_cert_file = resolved_cert
        self.client_key_file = resolved_key

    def _open(
        self,
        req: urllib.request.Request,
        *,
        timeout: float,
        allow_redirects: bool = False,
    ) -> Any:
        if allow_redirects:
            if self._redirect_opener is not None:
                return self._redirect_opener.open(req, timeout=timeout)
            return urllib.request.urlopen(req, timeout=timeout)
        return self._no_redirect_opener.open(req, timeout=timeout)

    def _request_with_headers(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        allow_redirects: bool = False,
    ) -> tuple[Any, dict[str, str]]:
        data: bytes | None = None
        req_headers = {"Accept": "application/json"}
        if self.api_token:
            req_headers["Authorization"] = f"Bearer {self.api_token}"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)

        req = urllib.request.Request(
            url=f"{self.endpoint}{path}",
            data=data,
            headers=req_headers,
            method=method,
        )
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            with self._open(req, timeout=effective_timeout, allow_redirects=allow_redirects) as resp:
                raw_bytes = resp.read(16 * 1024 * 1024 + 1)
                if len(raw_bytes) > 16 * 1024 * 1024:
                    raise SandboxError(resp.status, "response body exceeds 16 MiB client ceiling")
                raw = raw_bytes.decode("utf-8", errors="replace")
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                if not raw:
                    return None, resp_headers
                try:
                    return json.loads(raw), resp_headers
                except json.JSONDecodeError as exc:
                    raise SandboxError(resp.status, "invalid JSON response", payload=raw) from exc
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read(1 * 1024 * 1024).decode("utf-8", errors="replace")
            finally:
                exc.close()
            try:
                parsed = json.loads(raw) if raw else None
            except json.JSONDecodeError:
                parsed = raw
            raise SandboxError(exc.code, raw or exc.reason, payload=parsed) from exc

    def _request_raw_put_json(
        self,
        path: str,
        raw_body: bytes,
        *,
        content_type: str,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> tuple[Any, dict[str, str]]:
        req_headers = {
            "Accept": "application/json",
            "Content-Type": content_type,
            "Content-Length": str(len(raw_body)),
        }
        if self.api_token:
            req_headers["Authorization"] = f"Bearer {self.api_token}"
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            url=f"{self.endpoint}{path}",
            data=raw_body,
            headers=req_headers,
            method="PUT",
        )
        effective_timeout = max(self.timeout, DEFAULT_FILE_TRANSFER_TIMEOUT) if timeout is None else timeout
        try:
            with self._open(req, timeout=effective_timeout, allow_redirects=False) as resp:
                raw_resp = resp.read(16 * 1024 * 1024 + 1)
                if len(raw_resp) > 16 * 1024 * 1024:
                    raise SandboxError(resp.status, "response body exceeds 16 MiB client ceiling")
                text = raw_resp.decode("utf-8", errors="replace")
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                if not text:
                    return None, resp_headers
                try:
                    return json.loads(text), resp_headers
                except json.JSONDecodeError as exc:
                    raise SandboxError(resp.status, "invalid JSON response", payload=text) from exc
        except urllib.error.HTTPError as exc:
            try:
                raw_err = exc.read(1 * 1024 * 1024).decode("utf-8", errors="replace")
            finally:
                exc.close()
            try:
                parsed = json.loads(raw_err) if raw_err else None
            except json.JSONDecodeError:
                parsed = raw_err
            raise SandboxError(exc.code, raw_err or exc.reason, payload=parsed) from exc

    def _request_binary_get(
        self,
        path: str,
        *,
        accept: str,
        max_bytes: int,
        target_label: str,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> tuple[bytes, dict[str, str]]:
        req_headers = {"Accept": accept}
        if self.api_token:
            req_headers["Authorization"] = f"Bearer {self.api_token}"
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            url=f"{self.endpoint}{path}",
            headers=req_headers,
            method="GET",
        )
        effective_timeout = max(self.timeout, DEFAULT_FILE_TRANSFER_TIMEOUT) if timeout is None else timeout
        try:
            with self._open(req, timeout=effective_timeout, allow_redirects=False) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                hdr_size_raw = resp_headers.get("x-sandbox-file-size", "").strip()
                if hdr_size_raw.isdigit() and int(hdr_size_raw) > max_bytes:
                    raise OSError(
                        errno.EFBIG,
                        f"file exceeds limit of {max_bytes} bytes ({int(hdr_size_raw)} bytes)",
                        target_label,
                    )
                cl_raw = resp_headers.get("content-length")
                expected_len: int | None = None
                if cl_raw is not None:
                    cl_clean = cl_raw.strip()
                    if cl_clean.isdigit():
                        expected_len = int(cl_clean)
                        if expected_len > max_bytes:
                            raise OSError(
                                errno.EFBIG,
                                f"response exceeds limit of {max_bytes} bytes ({expected_len} bytes)",
                                target_label,
                            )
                buf = bytearray()
                while True:
                    remaining = (max_bytes + 1) - len(buf)
                    if remaining <= 0:
                        break
                    chunk = resp.read(min(65536, remaining))
                    if not chunk:
                        break
                    buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise OSError(
                        errno.EFBIG,
                        f"file exceeds limit of {max_bytes} bytes",
                        target_label,
                    )
                raw = bytes(buf)
                if expected_len is not None and len(raw) != expected_len:
                    raise OSError(
                        f"truncated download on {target_label!r}: received {len(raw)} of {expected_len} bytes"
                    )
                return raw, resp_headers
        except urllib.error.HTTPError as exc:
            try:
                raw_err = exc.read(1 * 1024 * 1024).decode("utf-8", errors="replace")
            finally:
                exc.close()
            try:
                parsed = json.loads(raw_err) if raw_err else None
            except json.JSONDecodeError:
                parsed = raw_err
            raise SandboxError(exc.code, raw_err or exc.reason, payload=parsed) from exc

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        allow_redirects: bool = False,
    ) -> Any:
        payload, _ = self._request_with_headers(
            method,
            path,
            body=body,
            headers=headers,
            timeout=timeout,
            allow_redirects=allow_redirects,
        )
        return payload

    def health(self) -> Any:
        return self._request("GET", "/health")

    def create_instance(self, spec: dict[str, Any] | None = None) -> Any:
        return self._request("POST", "/instances", body=spec or {})

    def list_instances(self) -> Any:
        return self._request("GET", "/instances")

    def inspect_instance(self, instance_id: str) -> Any:
        sid = _validate_path_segment(instance_id, "instance_id")
        return self._request("GET", f"/instances/{urllib.parse.quote(sid, safe='')}")

    def start_instance(self, instance_id: str) -> Any:
        sid = _validate_path_segment(instance_id, "instance_id")
        return self._request("POST", f"/instances/{urllib.parse.quote(sid, safe='')}/start")

    def stop_instance(self, instance_id: str) -> Any:
        sid = _validate_path_segment(instance_id, "instance_id")
        return self._request("POST", f"/instances/{urllib.parse.quote(sid, safe='')}/stop")

    def remove_instance(self, instance_id: str) -> Any:
        sid = _validate_path_segment(instance_id, "instance_id")
        return self._request("DELETE", f"/instances/{urllib.parse.quote(sid, safe='')}")

    def exec_command(
        self,
        instance_id: str,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
    ) -> Any:
        sid = _validate_path_segment(instance_id, "instance_id")
        payload: dict[str, Any] = {"command": command}
        if cwd:
            payload["cwd"] = cwd
        if env:
            payload["env"] = dict(env)
        http_timeout: float
        if timeout_seconds is not None:
            clamped = max(1, min(int(timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS))
            payload["timeout_seconds"] = clamped
            # Ensure HTTP socket read timeout exceeds server-side command timeout
            # with headroom for result serialization and network transit.
            http_timeout = max(self.timeout, float(clamped) + 15.0)
        else:
            # Server defaults to 30s exec timeout; always keep >= 15s HTTP headroom.
            http_timeout = max(self.timeout, 45.0)
        return self._request(
            "POST",
            f"/instances/{urllib.parse.quote(sid, safe='')}/exec",
            body=payload,
            timeout=http_timeout,
        )

    def start_exec_job(
        self,
        instance_id: str,
        command: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        idle_timeout_seconds: int | None = None,
        client_call_id: str | None = None,
    ) -> ExecJobSnapshot:
        """Start an asynchronous, streamable exec job via POST /instances/:id/exec/jobs."""
        sid = _validate_path_segment(instance_id, "instance_id")
        payload: dict[str, Any] = {"command": command}
        if cwd:
            payload["cwd"] = cwd
        if env:
            payload["env"] = dict(env)
        if timeout_seconds is not None:
            payload["timeout_seconds"] = max(1, min(int(timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS))
        if idle_timeout_seconds is not None:
            payload["idle_timeout_seconds"] = max(0, min(int(idle_timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS))
        if client_call_id is not None and client_call_id.strip():
            payload["client_call_id"] = client_call_id.strip()
        raw = self._request("POST", f"/instances/{urllib.parse.quote(sid, safe='')}/exec/jobs", body=payload)
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid exec job payload: {raw!r}")
        return ExecJobSnapshot.from_dict(data)

    def poll_exec_job(self, instance_id: str, job_id: str, *, after_seq: int = 0) -> ExecJobSnapshot:
        """Poll incremental output chunks and state via GET /instances/:id/exec/jobs/:job_id."""
        sid = _validate_path_segment(instance_id, "instance_id")
        jid = _validate_path_segment(job_id, "job_id")
        if isinstance(after_seq, bool) or not isinstance(after_seq, int) or after_seq < 0:
            raise ValueError("after_seq must be a non-negative integer")
        query = f"?after_seq={after_seq}" if after_seq > 0 else ""
        raw = self._request(
            "GET",
            f"/instances/{urllib.parse.quote(sid, safe='')}/exec/jobs/{urllib.parse.quote(jid, safe='')}{query}",
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid exec job payload: {raw!r}")
        return ExecJobSnapshot.from_dict(data)

    def cancel_exec_job(self, instance_id: str, job_id: str, *, timeout: float | None = None) -> ExecJobSnapshot:
        """Cancel a running exec job via POST /instances/:id/exec/jobs/:job_id/cancel."""
        sid = _validate_path_segment(instance_id, "instance_id")
        jid = _validate_path_segment(job_id, "job_id")
        raw = self._request(
            "POST",
            f"/instances/{urllib.parse.quote(sid, safe='')}/exec/jobs/{urllib.parse.quote(jid, safe='')}/cancel",
            timeout=timeout,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid exec job payload: {raw!r}")
        return ExecJobSnapshot.from_dict(data)

    # ------------------------------------------------------------------
    # Native Binary File & Tar-Archive Transfer (/instances/:id/files*)
    # ------------------------------------------------------------------

    def read_instance_file(
        self,
        instance_id: str,
        path: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
    ) -> FileReadResult:
        """Download raw file bytes via GET /instances/:id/files."""
        sid = _validate_path_segment(instance_id, "instance_id")
        norm_path = _validate_native_file_path(path, allow_root=False)
        if max_bytes is not None and (isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0):
            raise ValueError("max_bytes must be a non-negative integer or None")
        effective_limit = MAX_FILE_TRANSFER_BYTES if max_bytes is None else min(max_bytes, MAX_FILE_TRANSFER_BYTES)
        params: list[tuple[str, str]] = [("path", norm_path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(max(1, effective_limit))))
        url_path = f"/instances/{urllib.parse.quote(sid, safe='')}/files?{urllib.parse.urlencode(params)}"
        raw, resp_headers = self._request_binary_get(
            url_path,
            accept="application/octet-stream",
            max_bytes=effective_limit,
            target_label=norm_path,
            timeout=timeout,
        )
        size_hdr = resp_headers.get("x-sandbox-file-size", "").strip()
        size_bytes = int(size_hdr) if size_hdr.isdigit() else len(raw)
        sha256 = resp_headers.get("x-sandbox-file-sha256", "").strip()
        return FileReadResult(
            path=norm_path,
            data=raw,
            size_bytes=size_bytes,
            sha256=sha256,
        )

    def write_instance_file(
        self,
        instance_id: str,
        path: str,
        data: bytes,
        *,
        append: bool = False,
        mode: int | str | None = None,
        timeout: float | None = None,
    ) -> FileWriteResult:
        """Upload raw file bytes atomically via PUT /instances/:id/files."""
        sid = _validate_path_segment(instance_id, "instance_id")
        norm_path = _validate_native_file_path(path, allow_root=False)
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        raw_body = bytes(data)
        if len(raw_body) > MAX_FILE_TRANSFER_BYTES:
            raise OSError(
                errno.EFBIG,
                f"file exceeds limit of {MAX_FILE_TRANSFER_BYTES} bytes ({len(raw_body)} bytes)",
                norm_path,
            )
        mode_str = _validate_file_mode(mode)
        params: list[tuple[str, str]] = [("path", norm_path)]
        if append:
            params.append(("append", "true"))
        if mode_str is not None:
            params.append(("mode", mode_str))
        url_path = f"/instances/{urllib.parse.quote(sid, safe='')}/files?{urllib.parse.urlencode(params)}"
        payload, resp_headers = self._request_raw_put_json(
            url_path,
            raw_body,
            content_type="application/octet-stream",
            timeout=timeout,
        )
        unwrapped = _unwrap_envelope(payload)
        if not isinstance(unwrapped, dict):
            raise RuntimeError(f"sandbox returned invalid file write payload: {payload!r}")
        return FileWriteResult.from_dict(unwrapped, header_generation=_parse_header_generation(resp_headers))

    def delete_instance_file(
        self,
        instance_id: str,
        path: str,
        *,
        ignore_missing: bool = False,
        timeout: float | None = None,
    ) -> FileDeleteResult:
        """Delete a single regular file via DELETE /instances/:id/files."""
        sid = _validate_path_segment(instance_id, "instance_id")
        norm_path = _validate_native_file_path(path, allow_root=False)
        params: list[tuple[str, str]] = [("path", norm_path)]
        if ignore_missing:
            params.append(("ignore_missing", "true"))
        url_path = f"/instances/{urllib.parse.quote(sid, safe='')}/files?{urllib.parse.urlencode(params)}"
        payload, resp_headers = self._request_with_headers(
            "DELETE",
            url_path,
            timeout=timeout,
            allow_redirects=False,
        )
        unwrapped = _unwrap_envelope(payload)
        if not isinstance(unwrapped, dict) or not isinstance(unwrapped.get("deleted"), bool):
            raise SandboxError(
                501,
                "server does not support native file delete",
                payload={"code": "instance.unsupported"},
            )
        return FileDeleteResult.from_dict(unwrapped, header_generation=_parse_header_generation(resp_headers))

    def upload_instance_archive(
        self,
        instance_id: str,
        dest: str,
        archive_bytes: bytes,
        *,
        replace: Sequence[str] | None = None,
        read_only: bool = False,
        gzipped: bool = False,
        timeout: float | None = None,
    ) -> ArchiveUploadResult:
        """Upload and atomically extract a tar/tar.gz archive via PUT /instances/:id/files/archive."""
        sid = _validate_path_segment(instance_id, "instance_id")
        norm_dest = _validate_native_file_path(dest, allow_root=True)
        replace_dirs = _validate_replace_dirs(replace)
        if not isinstance(archive_bytes, (bytes, bytearray, memoryview)):
            raise TypeError("archive_bytes must be bytes-like")
        raw_body = bytes(archive_bytes)
        if len(raw_body) > MAX_FILE_TRANSFER_BYTES:
            raise OSError(
                errno.EFBIG,
                f"archive exceeds limit of {MAX_FILE_TRANSFER_BYTES} bytes ({len(raw_body)} bytes)",
                norm_dest,
            )
        params: list[tuple[str, str]] = [("dest", norm_dest)]
        if replace_dirs:
            params.append(("replace", ",".join(replace_dirs)))
        if read_only:
            params.append(("read_only", "true"))
        url_path = f"/instances/{urllib.parse.quote(sid, safe='')}/files/archive?{urllib.parse.urlencode(params)}"
        payload, resp_headers = self._request_raw_put_json(
            url_path,
            raw_body,
            content_type="application/gzip" if gzipped else "application/x-tar",
            timeout=timeout,
        )
        unwrapped = _unwrap_envelope(payload)
        if not isinstance(unwrapped, dict):
            raise RuntimeError(f"sandbox returned invalid archive upload payload: {payload!r}")
        return ArchiveUploadResult.from_dict(unwrapped, header_generation=_parse_header_generation(resp_headers))

    def download_instance_archive(
        self,
        instance_id: str,
        path: str,
        *,
        max_bytes: int | None = None,
        max_files: int | None = None,
        timeout: float | None = None,
    ) -> ArchiveDownloadResult:
        """Download a sanitized tar archive via GET /instances/:id/files/archive."""
        sid = _validate_path_segment(instance_id, "instance_id")
        norm_path = _validate_native_file_path(path, allow_root=True)
        if max_bytes is not None and (isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0):
            raise ValueError("max_bytes must be a positive integer or None")
        if max_files is not None and (isinstance(max_files, bool) or not isinstance(max_files, int) or max_files <= 0):
            raise ValueError("max_files must be a positive integer or None")
        params: list[tuple[str, str]] = [("path", norm_path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(min(max_bytes, MAX_FILE_TRANSFER_BYTES))))
        if max_files is not None:
            params.append(("max_files", str(min(max_files, DEFAULT_MAX_ARCHIVE_FILES))))
        url_path = f"/instances/{urllib.parse.quote(sid, safe='')}/files/archive?{urllib.parse.urlencode(params)}"
        raw, resp_headers = self._request_binary_get(
            url_path,
            accept="application/x-tar",
            max_bytes=_MAX_ARCHIVE_DOWNLOAD_WIRE_BYTES,
            target_label=norm_path,
            timeout=timeout,
        )
        ct = resp_headers.get("content-type", "application/x-tar").split(";", 1)[0].strip() or "application/x-tar"
        return ArchiveDownloadResult(
            path=norm_path,
            data=raw,
            content_type=ct,
            workspace_generation=_parse_header_generation(resp_headers),
        )

    def create_code_context(
        self,
        instance_id: str,
        *,
        language: str = "python",
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> CodeContextInfo:
        """Create a persistent stateful code interpreter context via POST /instances/:id/code/contexts."""
        sid = _validate_path_segment(instance_id, "instance_id")
        payload: dict[str, Any] = {"language": language}
        if cwd:
            payload["cwd"] = cwd
        if env:
            payload["env"] = dict(env)
        raw = self._request("POST", f"/instances/{urllib.parse.quote(sid, safe='')}/code/contexts", body=payload)
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid code context payload: {raw!r}")
        return CodeContextInfo.from_dict(data)

    def list_code_contexts(self, instance_id: str) -> list[CodeContextInfo]:
        """List active stateful code interpreter contexts via GET /instances/:id/code/contexts."""
        sid = _validate_path_segment(instance_id, "instance_id")
        raw = self._request("GET", f"/instances/{urllib.parse.quote(sid, safe='')}/code/contexts")
        data = _unwrap_envelope(raw)
        if not isinstance(data, list):
            raise RuntimeError(f"sandbox returned invalid code contexts payload: {raw!r}")
        return [CodeContextInfo.from_dict(item) for item in data if isinstance(item, dict)]

    def execute_code(
        self,
        instance_id: str,
        context_id: str,
        code: str,
        *,
        timeout_seconds: int | None = None,
    ) -> CodeExecutionResult:
        """Execute a code cell in a stateful context via POST /instances/:id/code/contexts/:context_id/execute."""
        sid = _validate_path_segment(instance_id, "instance_id")
        cid = _validate_path_segment(context_id, "context_id")
        payload: dict[str, Any] = {"code": code}
        effective_http_timeout: float | None = None
        if timeout_seconds is not None:
            clamped = max(1, min(int(timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS))
            payload["timeout_seconds"] = clamped
            effective_http_timeout = max(self.timeout, float(clamped) + 15.0)
        else:
            effective_http_timeout = max(self.timeout, 45.0)
        raw = self._request(
            "POST",
            f"/instances/{urllib.parse.quote(sid, safe='')}/code/contexts/{urllib.parse.quote(cid, safe='')}/execute",
            body=payload,
            timeout=effective_http_timeout,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid code execution payload: {raw!r}")
        return CodeExecutionResult.from_dict(data)

    def reset_code_context(self, instance_id: str, context_id: str) -> CodeContextInfo:
        """Restart the underlying kernel and clear memory via POST /instances/:id/code/contexts/:context_id/reset."""
        sid = _validate_path_segment(instance_id, "instance_id")
        cid = _validate_path_segment(context_id, "context_id")
        raw = self._request(
            "POST",
            f"/instances/{urllib.parse.quote(sid, safe='')}/code/contexts/{urllib.parse.quote(cid, safe='')}/reset",
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid code context payload: {raw!r}")
        return CodeContextInfo.from_dict(data)

    def delete_code_context(self, instance_id: str, context_id: str) -> CodeContextDeleteResult:
        """Terminate and remove a stateful code context via DELETE /instances/:id/code/contexts/:context_id."""
        sid = _validate_path_segment(instance_id, "instance_id")
        cid = _validate_path_segment(context_id, "context_id")
        raw = self._request(
            "DELETE",
            f"/instances/{urllib.parse.quote(sid, safe='')}/code/contexts/{urllib.parse.quote(cid, safe='')}",
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid code context delete payload: {raw!r}")
        return CodeContextDeleteResult(
            context_id=str(data.get("context_id", cid)),
            deleted=bool(data.get("deleted", True)),
        )

    def _stream_exec_job_url(
        self,
        url_path: str,
        *,
        timeout: float | None = None,
    ) -> Iterator[ExecStreamEvent]:
        headers = {"Accept": "text/event-stream"}
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        req = urllib.request.Request(
            url=f"{self.endpoint}{url_path}",
            headers=headers,
            method="GET",
        )
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            resp = self._open(req, timeout=effective_timeout, allow_redirects=False)
        except urllib.error.HTTPError as exc:
            try:
                raw_err = exc.read().decode("utf-8", errors="replace")
            finally:
                exc.close()
            try:
                parsed_err = json.loads(raw_err) if raw_err else None
            except json.JSONDecodeError:
                parsed_err = raw_err
            raise SandboxError(exc.code, raw_err or exc.reason, payload=parsed_err) from exc

        event_name = ""
        event_id: int | None = None
        data_lines: list[str] = []

        def _flush() -> ExecStreamEvent | None:
            nonlocal event_name, event_id, data_lines
            if not data_lines:
                event_name = ""
                event_id = None
                return None
            raw_data = "\n".join(data_lines)
            name = event_name or "message"
            cur_id = event_id
            event_name = ""
            event_id = None
            data_lines = []
            if name not in ("chunk", "done"):
                return None
            try:
                parsed = json.loads(raw_data)
            except json.JSONDecodeError as exc:
                raise SandboxError(resp.status, "invalid JSON in SSE event", payload=raw_data) from exc
            if not isinstance(parsed, dict):
                raise SandboxError(resp.status, "invalid SSE event payload", payload=raw_data)
            if name == "chunk":
                return ExecStreamEvent(event="chunk", data=ExecOutputChunk.from_dict(parsed), event_id=cur_id)
            return ExecStreamEvent(event="done", data=ExecJobSnapshot.from_dict(parsed), event_id=cur_id)

        with resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:
                    evt = _flush()
                    if evt is not None:
                        yield evt
                    continue
                if line.startswith(":"):
                    continue
                if line.startswith("event:"):
                    event_name = line[6:].strip()
                elif line.startswith("id:"):
                    val = line[3:].strip()
                    if val.isdigit():
                        event_id = int(val)
                elif line.startswith("data:"):
                    data_lines.append(line[5:].lstrip(" "))
            tail = _flush()
            if tail is not None:
                yield tail

    def stream_exec_job(
        self,
        instance_id: str,
        job_id: str,
        *,
        after_seq: int = 0,
        timeout: float | None = None,
    ) -> Iterator[ExecStreamEvent]:
        """Stream live stdout/stderr chunks and terminal status over SSE."""
        sid = _validate_path_segment(instance_id, "instance_id")
        jid = _validate_path_segment(job_id, "job_id")
        if isinstance(after_seq, bool) or not isinstance(after_seq, int) or after_seq < 0:
            raise ValueError("after_seq must be a non-negative integer")
        query = f"?after_seq={after_seq}" if after_seq > 0 else ""
        url_path = f"/instances/{urllib.parse.quote(sid, safe='')}/exec/jobs/{urllib.parse.quote(jid, safe='')}/stream{query}"
        return self._stream_exec_job_url(url_path, timeout=timeout)

    # ------------------------------------------------------------------
    # Local Composable Capabilities (/composable/*)
    # ------------------------------------------------------------------

    def list_capabilities(self) -> list[ComposableCapability]:
        """Discover enabled declarative capabilities via GET /composable/capabilities."""
        payload = self._request("GET", "/composable/capabilities", allow_redirects=False)
        data = _unwrap_envelope(payload)
        if not isinstance(data, list):
            raise RuntimeError(f"sandbox returned invalid capabilities payload: {payload!r}")
        return [ComposableCapability.from_dict(item) for item in data if isinstance(item, dict)]

    def list_network_policies(self) -> list[ComposableNetworkPolicy]:
        """Discover operator-predefined outbound network policies via GET /composable/network-policies."""
        payload = self._request("GET", "/composable/network-policies", allow_redirects=False)
        data = _unwrap_envelope(payload)
        if not isinstance(data, list):
            raise RuntimeError(f"sandbox returned invalid network policies payload: {payload!r}")
        return [ComposableNetworkPolicy.from_dict(item) for item in data if isinstance(item, dict)]

    def create_workspace(
        self,
        workspace_id: str,
        capabilities: Sequence[str],
        *,
        network_policy_ref: str | None = None,
    ) -> ComposableWorkspace:
        """Create a composable workspace with initial capability slots and optional predefined network_policy_ref."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        cap_list = [_validate_capability_id(cap, "capabilities item") for cap in capabilities]
        body: dict[str, Any] = {"id": ws_id, "capabilities": cap_list}
        if network_policy_ref is not None and network_policy_ref.strip():
            body["network_policy_ref"] = _validate_capability_id(network_policy_ref.strip(), "network_policy_ref")
        payload, resp_headers = self._request_with_headers(
            "POST",
            "/composable/workspaces",
            body=body,
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace payload: {payload!r}")
        return ComposableWorkspace.from_dict(data, etag=resp_headers.get("etag"))

    def list_workspaces(self) -> list[ComposableWorkspace]:
        """List caller-tenant composable workspaces."""
        payload = self._request("GET", "/composable/workspaces", allow_redirects=False)
        data = _unwrap_envelope(payload)
        if not isinstance(data, list):
            raise RuntimeError(f"sandbox returned invalid workspaces payload: {payload!r}")
        return [ComposableWorkspace.from_dict(item) for item in data if isinstance(item, dict)]

    def inspect_workspace(self, workspace_id: str) -> ComposableWorkspace:
        """Inspect a composable workspace and capture its current ETag."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        payload, resp_headers = self._request_with_headers(
            "GET",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}",
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace payload: {payload!r}")
        return ComposableWorkspace.from_dict(data, etag=resp_headers.get("etag"))

    def attach_slot(
        self,
        workspace_id: str,
        capability: str,
        *,
        access_mode: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableSlot:
        """On-demand attach a capability slot to an existing workspace."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        cap = _validate_capability_id(capability)
        mode = _validate_access_mode(access_mode)
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)

        body: dict[str, Any] = {"capability": cap}
        if mode is not None:
            body["access_mode"] = mode
        if gen is not None:
            body["expected_generation"] = gen
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None

        payload = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/slots",
            body=body,
            headers=headers,
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid slot payload: {payload!r}")
        slot = ComposableSlot.from_dict(data)
        if mode is not None and slot.access_mode != mode:
            raise RuntimeError(
                f"sandbox slot access_mode mismatch: requested {mode!r}, got {slot.access_mode!r}"
            )
        return slot

    def ensure_capability(
        self,
        workspace_id: str,
        capability: str,
        *,
        access_mode: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableEnsureResult:
        """Idempotently ensure a capability is plugged into a running workspace
        (reusing an existing direct or composite slot, or hot-attaching on demand)."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        cap = _validate_capability_id(capability)
        mode = _validate_access_mode(access_mode)
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)

        body: dict[str, Any] = {}
        if mode is not None:
            body["access_mode"] = mode
        if gen is not None:
            body["expected_generation"] = gen
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None

        payload, resp_headers = self._request_with_headers(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
            f"/capabilities/{urllib.parse.quote(cap, safe='')}/ensure",
            body=body if body else None,
            headers=headers,
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid ensure payload: {payload!r}")
        ensured = ComposableEnsureResult.from_dict(data, etag=resp_headers.get("etag"))
        if mode is not None and ensured.slot.access_mode != mode:
            raise RuntimeError(
                f"sandbox slot access_mode mismatch: requested {mode!r}, got {ensured.slot.access_mode!r}"
            )
        return ensured

    def exec_in_workspace(
        self,
        workspace_id: str,
        command: str,
        *,
        capability: str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableWorkspaceExecResult:
        """Execute a bounded command inside a workspace, automatically plugging
        in the required capability slot (default 'coding') if not yet attached."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)

        body: dict[str, Any] = {"command": command}
        if capability is not None:
            body["capability"] = _validate_capability_id(capability)
        if cwd:
            body["cwd"] = cwd
        if env:
            body["env"] = dict(env)
        effective_http_timeout: float | None = None
        if timeout_seconds is not None:
            clamped = max(1, min(int(timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS))
            body["timeout_seconds"] = clamped
            effective_http_timeout = max(self.timeout, float(clamped) + 15.0)
        else:
            effective_http_timeout = max(self.timeout, 45.0)
        if gen is not None:
            body["expected_generation"] = gen
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None

        payload, resp_headers = self._request_with_headers(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/exec",
            body=body,
            headers=headers,
            timeout=effective_http_timeout,
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace exec payload: {payload!r}")
        return ComposableWorkspaceExecResult.from_dict(data, etag=resp_headers.get("etag"))

    # ------------------------------------------------------------------
    # Composable Async Exec Jobs (/composable/workspaces/:id/exec/jobs*)
    # ------------------------------------------------------------------

    def start_workspace_exec_job(
        self,
        workspace_id: str,
        command: str,
        *,
        capability: str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        idle_timeout_seconds: int | None = None,
        client_call_id: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ExecJobSnapshot:
        """Start an asynchronous exec job in a composable workspace via POST /composable/workspaces/:id/exec/jobs."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)

        body: dict[str, Any] = {"command": command}
        if capability is not None:
            body["capability"] = _validate_capability_id(capability)
        if cwd:
            body["cwd"] = cwd
        if env:
            body["env"] = dict(env)
        if timeout_seconds is not None:
            body["timeout_seconds"] = max(1, min(int(timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS))
        if idle_timeout_seconds is not None:
            body["idle_timeout_seconds"] = max(0, min(int(idle_timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS))
        if client_call_id is not None and client_call_id.strip():
            body["client_call_id"] = client_call_id.strip()
        if gen is not None:
            body["expected_generation"] = gen
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None

        raw = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/exec/jobs",
            body=body,
            headers=headers,
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace exec job payload: {raw!r}")
        return ExecJobSnapshot.from_dict(data)

    def list_workspace_exec_jobs(
        self,
        workspace_id: str,
        *,
        client_call_id: str | None = None,
        after_seq: int = 0,
    ) -> list[ExecJobSnapshot]:
        """List or look up async exec jobs via GET /composable/workspaces/:id/exec/jobs."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        if isinstance(after_seq, bool) or not isinstance(after_seq, int) or after_seq < 0:
            raise ValueError("after_seq must be a non-negative integer")
        params: list[tuple[str, str]] = []
        if client_call_id is not None and client_call_id.strip():
            params.append(("client_call_id", client_call_id.strip()))
        if after_seq > 0:
            params.append(("after_seq", str(after_seq)))
        qs = f"?{urllib.parse.urlencode(params)}" if params else ""
        raw = self._request(
            "GET",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/exec/jobs{qs}",
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if isinstance(data, list):
            return [ExecJobSnapshot.from_dict(item) for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            return [ExecJobSnapshot.from_dict(data)]
        raise RuntimeError(f"sandbox returned invalid workspace exec jobs payload: {raw!r}")

    def get_workspace_exec_job(
        self,
        workspace_id: str,
        job_id: str,
        *,
        after_seq: int = 0,
    ) -> ExecJobSnapshot:
        """Poll incremental output chunks and state via GET /composable/workspaces/:id/exec/jobs/:job_id."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        jid = _validate_path_segment(job_id, "job_id")
        if isinstance(after_seq, bool) or not isinstance(after_seq, int) or after_seq < 0:
            raise ValueError("after_seq must be a non-negative integer")
        query = f"?after_seq={after_seq}" if after_seq > 0 else ""
        raw = self._request(
            "GET",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/exec/jobs/{urllib.parse.quote(jid, safe='')}{query}",
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace exec job payload: {raw!r}")
        return ExecJobSnapshot.from_dict(data)

    poll_workspace_exec_job = get_workspace_exec_job

    def stream_workspace_exec_job(
        self,
        workspace_id: str,
        job_id: str,
        *,
        after_seq: int = 0,
        timeout: float | None = None,
    ) -> Iterator[ExecStreamEvent]:
        """Stream live output chunks and terminal status via GET /composable/workspaces/:id/exec/jobs/:job_id/stream."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        jid = _validate_path_segment(job_id, "job_id")
        if isinstance(after_seq, bool) or not isinstance(after_seq, int) or after_seq < 0:
            raise ValueError("after_seq must be a non-negative integer")
        query = f"?after_seq={after_seq}" if after_seq > 0 else ""
        url_path = (
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
            f"/exec/jobs/{urllib.parse.quote(jid, safe='')}/stream{query}"
        )
        return self._stream_exec_job_url(url_path, timeout=timeout)

    def cancel_workspace_exec_job(
        self,
        workspace_id: str,
        job_id: str,
        *,
        timeout: float | None = None,
    ) -> ExecJobSnapshot:
        """Cancel a running composable exec job via POST /composable/workspaces/:id/exec/jobs/:job_id/cancel."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        jid = _validate_path_segment(job_id, "job_id")
        raw = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/exec/jobs/{urllib.parse.quote(jid, safe='')}/cancel",
            timeout=timeout,
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace exec job payload: {raw!r}")
        return ExecJobSnapshot.from_dict(data)

    # ------------------------------------------------------------------
    # Composable Native Binary File & Tar-Archive Transfer (/composable/workspaces/:id/files*)
    # ------------------------------------------------------------------

    def read_workspace_file(
        self,
        workspace_id: str,
        path: str,
        *,
        max_bytes: int | None = None,
        capability: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
        timeout: float | None = None,
    ) -> FileReadResult:
        """Download raw file bytes via GET /composable/workspaces/:id/files."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        norm_path = _validate_native_file_path(path, allow_root=False)
        if max_bytes is not None and (isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0):
            raise ValueError("max_bytes must be a non-negative integer or None")
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)
        effective_limit = MAX_FILE_TRANSFER_BYTES if max_bytes is None else min(max_bytes, MAX_FILE_TRANSFER_BYTES)
        params: list[tuple[str, str]] = [("path", norm_path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(max(1, effective_limit))))
        if capability is not None:
            params.append(("capability", _validate_capability_id(capability)))
        if gen is not None:
            params.append(("expected_generation", str(gen)))
        url_path = f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/files?{urllib.parse.urlencode(params)}"
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None
        raw, resp_headers = self._request_binary_get(
            url_path,
            accept="application/octet-stream",
            max_bytes=effective_limit,
            target_label=norm_path,
            headers=headers,
            timeout=timeout,
        )
        size_hdr = resp_headers.get("x-sandbox-file-size", "").strip()
        size_bytes = int(size_hdr) if size_hdr.isdigit() else len(raw)
        sha256 = resp_headers.get("x-sandbox-file-sha256", "").strip()
        return FileReadResult(
            path=norm_path,
            data=raw,
            size_bytes=size_bytes,
            sha256=sha256,
            workspace_generation=_parse_header_generation(resp_headers),
        )

    def write_workspace_file(
        self,
        workspace_id: str,
        path: str,
        data: bytes,
        *,
        append: bool = False,
        mode: int | str | None = None,
        capability: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
        timeout: float | None = None,
    ) -> FileWriteResult:
        """Upload raw file bytes atomically via PUT /composable/workspaces/:id/files."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        norm_path = _validate_native_file_path(path, allow_root=False)
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        raw_body = bytes(data)
        if len(raw_body) > MAX_FILE_TRANSFER_BYTES:
            raise OSError(
                errno.EFBIG,
                f"file exceeds limit of {MAX_FILE_TRANSFER_BYTES} bytes ({len(raw_body)} bytes)",
                norm_path,
            )
        mode_str = _validate_file_mode(mode)
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)
        params: list[tuple[str, str]] = [("path", norm_path)]
        if append:
            params.append(("append", "true"))
        if mode_str is not None:
            params.append(("mode", mode_str))
        if capability is not None:
            params.append(("capability", _validate_capability_id(capability)))
        if gen is not None:
            params.append(("expected_generation", str(gen)))
        url_path = f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/files?{urllib.parse.urlencode(params)}"
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None
        payload, resp_headers = self._request_raw_put_json(
            url_path,
            raw_body,
            content_type="application/octet-stream",
            headers=headers,
            timeout=timeout,
        )
        unwrapped = _unwrap_envelope(payload)
        if not isinstance(unwrapped, dict):
            raise RuntimeError(f"sandbox returned invalid workspace file write payload: {payload!r}")
        return FileWriteResult.from_dict(unwrapped, header_generation=_parse_header_generation(resp_headers))

    def delete_workspace_file(
        self,
        workspace_id: str,
        path: str,
        *,
        ignore_missing: bool = False,
        capability: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
        timeout: float | None = None,
    ) -> FileDeleteResult:
        """Delete a single regular file via DELETE /composable/workspaces/:id/files."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        norm_path = _validate_native_file_path(path, allow_root=False)
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)
        params: list[tuple[str, str]] = [("path", norm_path)]
        if ignore_missing:
            params.append(("ignore_missing", "true"))
        if capability is not None:
            params.append(("capability", _validate_capability_id(capability)))
        if gen is not None:
            params.append(("expected_generation", str(gen)))
        url_path = f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/files?{urllib.parse.urlencode(params)}"
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None
        payload, resp_headers = self._request_with_headers(
            "DELETE",
            url_path,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
        unwrapped = _unwrap_envelope(payload)
        if not isinstance(unwrapped, dict) or not isinstance(unwrapped.get("deleted"), bool):
            raise SandboxError(
                501,
                "server does not support native workspace file delete",
                payload={"code": "instance.unsupported"},
            )
        return FileDeleteResult.from_dict(unwrapped, header_generation=_parse_header_generation(resp_headers))

    def upload_workspace_archive(
        self,
        workspace_id: str,
        dest: str,
        archive_bytes: bytes,
        *,
        replace: Sequence[str] | None = None,
        read_only: bool = False,
        gzipped: bool = False,
        capability: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
        timeout: float | None = None,
    ) -> ArchiveUploadResult:
        """Upload and atomically extract a tar/tar.gz archive via PUT /composable/workspaces/:id/files/archive."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        norm_dest = _validate_native_file_path(dest, allow_root=True)
        replace_dirs = _validate_replace_dirs(replace)
        if not isinstance(archive_bytes, (bytes, bytearray, memoryview)):
            raise TypeError("archive_bytes must be bytes-like")
        raw_body = bytes(archive_bytes)
        if len(raw_body) > MAX_FILE_TRANSFER_BYTES:
            raise OSError(
                errno.EFBIG,
                f"archive exceeds limit of {MAX_FILE_TRANSFER_BYTES} bytes ({len(raw_body)} bytes)",
                norm_dest,
            )
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)
        params: list[tuple[str, str]] = [("dest", norm_dest)]
        if replace_dirs:
            params.append(("replace", ",".join(replace_dirs)))
        if read_only:
            params.append(("read_only", "true"))
        if capability is not None:
            params.append(("capability", _validate_capability_id(capability)))
        if gen is not None:
            params.append(("expected_generation", str(gen)))
        url_path = f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/files/archive?{urllib.parse.urlencode(params)}"
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None
        payload, resp_headers = self._request_raw_put_json(
            url_path,
            raw_body,
            content_type="application/gzip" if gzipped else "application/x-tar",
            headers=headers,
            timeout=timeout,
        )
        unwrapped = _unwrap_envelope(payload)
        if not isinstance(unwrapped, dict):
            raise RuntimeError(f"sandbox returned invalid workspace archive upload payload: {payload!r}")
        return ArchiveUploadResult.from_dict(unwrapped, header_generation=_parse_header_generation(resp_headers))

    def download_workspace_archive(
        self,
        workspace_id: str,
        path: str,
        *,
        max_bytes: int | None = None,
        max_files: int | None = None,
        capability: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
        timeout: float | None = None,
    ) -> ArchiveDownloadResult:
        """Download a sanitized tar archive via GET /composable/workspaces/:id/files/archive."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        norm_path = _validate_native_file_path(path, allow_root=True)
        if max_bytes is not None and (isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0):
            raise ValueError("max_bytes must be a positive integer or None")
        if max_files is not None and (isinstance(max_files, bool) or not isinstance(max_files, int) or max_files <= 0):
            raise ValueError("max_files must be a positive integer or None")
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)
        params: list[tuple[str, str]] = [("path", norm_path)]
        if max_bytes is not None:
            params.append(("max_bytes", str(min(max_bytes, MAX_FILE_TRANSFER_BYTES))))
        if max_files is not None:
            params.append(("max_files", str(min(max_files, DEFAULT_MAX_ARCHIVE_FILES))))
        if capability is not None:
            params.append(("capability", _validate_capability_id(capability)))
        if gen is not None:
            params.append(("expected_generation", str(gen)))
        url_path = f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/files/archive?{urllib.parse.urlencode(params)}"
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None
        raw, resp_headers = self._request_binary_get(
            url_path,
            accept="application/x-tar",
            max_bytes=_MAX_ARCHIVE_DOWNLOAD_WIRE_BYTES,
            target_label=norm_path,
            headers=headers,
            timeout=timeout,
        )
        ct = resp_headers.get("content-type", "application/x-tar").split(";", 1)[0].strip() or "application/x-tar"
        return ArchiveDownloadResult(
            path=norm_path,
            data=raw,
            content_type=ct,
            workspace_generation=_parse_header_generation(resp_headers),
        )

    def create_workspace_code_context(
        self,
        workspace_id: str,
        *,
        capability: str | None = None,
        language: str = "python",
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> WorkspaceCodeContextInfo:
        """Create a persistent stateful Python code context inside a composable
        workspace (auto-attaching the target capability slot on demand)."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)
        body: dict[str, Any] = {"language": language}
        if capability is not None:
            body["capability"] = _validate_capability_id(capability)
        if cwd:
            body["cwd"] = cwd
        if env:
            body["env"] = dict(env)
        if gen is not None:
            body["expected_generation"] = gen
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None
        payload, resp_headers = self._request_with_headers(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/code/contexts",
            body=body,
            headers=headers,
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace code context payload: {payload!r}")
        return WorkspaceCodeContextInfo.from_dict(data, etag=resp_headers.get("etag"))

    def list_workspace_code_contexts(self, workspace_id: str) -> list[WorkspaceCodeContextInfo]:
        """List active stateful code contexts inside a composable workspace."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        payload = self._request(
            "GET",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/code/contexts",
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, list):
            raise RuntimeError(f"sandbox returned invalid workspace code contexts payload: {payload!r}")
        return [WorkspaceCodeContextInfo.from_dict(item) for item in data if isinstance(item, dict)]

    def execute_workspace_code(
        self,
        workspace_id: str,
        context_id: str,
        code: str,
        *,
        timeout_seconds: int | None = None,
    ) -> WorkspaceCodeExecutionResult:
        """Execute a code cell in a workspace's persistent stateful Python kernel."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        cid = _validate_path_segment(context_id, "context_id")
        body: dict[str, Any] = {"code": code}
        effective_http_timeout: float | None = None
        if timeout_seconds is not None:
            clamped = max(1, min(int(timeout_seconds), MAX_EXEC_TIMEOUT_SECONDS))
            body["timeout_seconds"] = clamped
            effective_http_timeout = max(self.timeout, float(clamped) + 15.0)
        else:
            effective_http_timeout = max(self.timeout, 45.0)
        payload = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
            f"/code/contexts/{urllib.parse.quote(cid, safe='')}/execute",
            body=body,
            timeout=effective_http_timeout,
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace code execution payload: {payload!r}")
        return WorkspaceCodeExecutionResult.from_dict(data)

    def reset_workspace_code_context(self, workspace_id: str, context_id: str) -> WorkspaceCodeContextInfo:
        """Restart the workspace's Python kernel and clear in-memory variables."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        cid = _validate_path_segment(context_id, "context_id")
        payload = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
            f"/code/contexts/{urllib.parse.quote(cid, safe='')}/reset",
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace code context payload: {payload!r}")
        return WorkspaceCodeContextInfo.from_dict(data)

    def delete_workspace_code_context(self, workspace_id: str, context_id: str) -> CodeContextDeleteResult:
        """Terminate and remove a workspace's stateful Python code context."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        cid = _validate_path_segment(context_id, "context_id")
        payload = self._request(
            "DELETE",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
            f"/code/contexts/{urllib.parse.quote(cid, safe='')}",
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid workspace code context delete payload: {payload!r}")
        return CodeContextDeleteResult(
            context_id=str(data.get("context_id", cid)),
            deleted=bool(data.get("deleted", True)),
        )

    def detach_slot(
        self,
        workspace_id: str,
        capability: str,
        *,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableSlotDetachResult:
        """Revoke access and destroy a single capability slot."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        cap = _validate_capability_id(capability)
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)

        path = (
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
            f"/slots/{urllib.parse.quote(cap, safe='')}"
        )
        if gen is not None:
            path = f"{path}?{urllib.parse.urlencode({'expected_generation': gen})}"
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None

        payload = self._request("DELETE", path, headers=headers, allow_redirects=False)
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid detach payload: {payload!r}")
        resp_ws = data.get("workspace_id")
        resp_cap = data.get("capability")
        if resp_ws != ws_id or resp_cap != cap:
            raise RuntimeError(
                f"sandbox detach confirmation mismatch: expected ({ws_id!r}, {cap!r}), got ({resp_ws!r}, {resp_cap!r})"
            )
        return ComposableSlotDetachResult(workspace_id=ws_id, capability=cap)

    def destroy_workspace(
        self,
        workspace_id: str,
        *,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableWorkspaceDeleteResult:
        """Destroy a composable workspace and release its WorkspaceSession."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)

        path = f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
        if gen is not None:
            path = f"{path}?{urllib.parse.urlencode({'expected_generation': gen})}"
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None

        payload = self._request("DELETE", path, headers=headers, allow_redirects=False)
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict) or data.get("id") != ws_id:
            raise RuntimeError(f"sandbox destroy confirmation mismatch for {ws_id!r}: {payload!r}")
        return ComposableWorkspaceDeleteResult(id=ws_id)

    def issue_slot_grant(
        self,
        workspace_id: str,
        capability: str,
        *,
        access_mode: str | None = None,
        auto_attach: bool = False,
        if_match: str | int | None = None,
    ) -> ComposableGrant:
        """Issue a short-lived one-time browser grant for a web-accessible slot."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        cap = _validate_capability_id(capability)
        mode = _validate_access_mode(access_mode)
        match = _format_if_match(if_match)
        body_dict: dict[str, Any] = {}
        if mode is not None:
            body_dict["access_mode"] = mode
        if auto_attach:
            body_dict["auto_attach"] = True
        body: dict[str, Any] | None = body_dict if body_dict else None
        payload = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
            f"/slots/{urllib.parse.quote(cap, safe='')}/grants",
            body=body,
            headers={"If-Match": match} if match else None,
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid grant payload: {payload!r}")
        grant = ComposableGrant.from_dict(data)
        if mode is not None and grant.access_mode != mode:
            revoke_note = ""
            if grant.grant_id:
                try:
                    rev = self.revoke_grant(grant.grant_id)
                    if not rev.revoked:
                        revoke_note = (
                            f"; compensating revoke of grant_id={grant.grant_id!r} returned revoked=False"
                        )
                except Exception as exc:
                    revoke_note = (
                        f"; compensating revoke of grant_id={grant.grant_id!r} failed: {exc}"
                    )
            raise RuntimeError(
                f"sandbox grant access_mode mismatch: requested {mode!r}, got {grant.access_mode!r}{revoke_note}"
            )
        return grant

    def revoke_grant(self, grant_id: str) -> ComposableGrantRevokeResult:
        """Immediately revoke a browser grant and close active WebSockets/streams."""
        gid = _validate_path_segment(grant_id, "grant_id")
        payload = self._request(
            "DELETE",
            f"/composable/grants/{urllib.parse.quote(gid, safe='')}",
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict) or data.get("grant_id") != gid or "revoked" not in data:
            raise RuntimeError(f"sandbox revoke confirmation invalid for {gid!r}: {payload!r}")
        raw_revoked = data["revoked"]
        if isinstance(raw_revoked, bool):
            revoked = raw_revoked
        elif isinstance(raw_revoked, str) and raw_revoked.lower() in ("true", "false"):
            revoked = raw_revoked.lower() == "true"
        else:
            raise RuntimeError(f"sandbox revoke confirmation returned invalid revoked flag: {raw_revoked!r}")
        return ComposableGrantRevokeResult(grant_id=gid, revoked=revoked)

    def create_snapshot(
        self,
        workspace_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableSnapshot:
        """Create an immutable SHA-256-verified snapshot of a composable workspace."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)
        body: dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if description is not None:
            body["description"] = description
        if gen is not None:
            body["expected_generation"] = gen
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None
        payload = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/snapshots",
            body=body if body else None,
            headers=headers,
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid snapshot payload: {payload!r}")
        return ComposableSnapshot.from_dict(data)

    def list_snapshots(self, workspace_id: str | None = None) -> list[ComposableSnapshot]:
        """List snapshots owned by the caller tenant (optionally filtered by workspace)."""
        if workspace_id is not None:
            ws_id = _validate_path_segment(workspace_id, "workspace_id")
            path = f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}/snapshots"
        else:
            path = "/composable/snapshots"
        payload = self._request("GET", path, allow_redirects=False)
        data = _unwrap_envelope(payload)
        if not isinstance(data, list):
            raise RuntimeError(f"sandbox returned invalid snapshots payload: {payload!r}")
        return [ComposableSnapshot.from_dict(item) for item in data if isinstance(item, dict)]

    def restore_snapshot(
        self,
        workspace_id: str,
        snapshot_id: str,
        *,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableSnapshot:
        """Restore a same-tenant snapshot into workspace_id (rollback or cross-workspace clone)."""
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        sid = _validate_path_segment(snapshot_id, "snapshot_id")
        gen = _validate_positive_generation(expected_generation, "expected_generation")
        if_match_hdr = _format_if_match(if_match)
        body: dict[str, Any] | None = {"expected_generation": gen} if gen is not None else None
        headers = {"If-Match": if_match_hdr} if if_match_hdr is not None else None
        payload = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
            f"/snapshots/{urllib.parse.quote(sid, safe='')}/restore",
            body=body,
            headers=headers,
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid snapshot restore payload: {payload!r}")
        return ComposableSnapshot.from_dict(data)

    def delete_snapshot(self, snapshot_id: str) -> ComposableSnapshotDeleteResult:
        """Permanently delete a tenant-owned workspace snapshot."""
        sid = _validate_path_segment(snapshot_id, "snapshot_id")
        payload = self._request(
            "DELETE",
            f"/composable/snapshots/{urllib.parse.quote(sid, safe='')}",
            allow_redirects=False,
        )
        data = _unwrap_envelope(payload)
        if not isinstance(data, dict) or data.get("snapshot_id") != sid or "deleted" not in data:
            raise RuntimeError(f"sandbox snapshot delete confirmation invalid for {sid!r}: {payload!r}")
        return ComposableSnapshotDeleteResult(snapshot_id=sid, deleted=bool(data["deleted"]))

    def capture_slot_frame(
        self,
        workspace_id: str,
        slot: str,
        *,
        expected_generation: int | None = None,
        expected_slot_generation: int | None = None,
        if_match: str | int | None = None,
        max_width: int | None = None,
        format: str | None = None,
        surface: str | None = None,
        target_id: str | None = None,
        if_none_match: str | None = None,
        timeout: float | None = None,
    ) -> SlotFrameResult:
        """Capture a single bounded keyframe from a graphical composable slot.

        Returns raw PNG or WebP bytes (max 2 MiB) or ``not_modified=True`` with
        empty bytes when ``if_none_match`` matches the slot's current frame ETag.
        """
        ws_id = _validate_path_segment(workspace_id, "workspace_id")
        slot_cap = _validate_capability_id(slot, "slot")
        ws_gen = _validate_positive_generation(expected_generation, "expected_generation")
        slot_gen = _validate_positive_generation(expected_slot_generation, "expected_slot_generation")
        if_match_hdr = _format_if_match(if_match)

        params: list[tuple[str, str]] = []
        if ws_gen is not None:
            params.append(("expected_generation", str(ws_gen)))
        if slot_gen is not None:
            params.append(("expected_slot_generation", str(slot_gen)))
        if max_width is not None:
            if isinstance(max_width, bool) or not isinstance(max_width, int) or max_width < 64 or max_width > 1920:
                raise ValueError("max_width must be an integer between 64 and 1920")
            params.append(("max_width", str(max_width)))
        fmt_norm: str | None = None
        if format is not None:
            fmt_norm = format.strip().lower()
            if fmt_norm not in ("png", "webp"):
                raise ValueError(f"format must be 'png' or 'webp', got {format!r}")
            params.append(("format", fmt_norm))
        if surface is not None:
            surf_norm = surface.strip().lower()
            if surf_norm not in ("auto", "desktop_display", "browser_page"):
                raise ValueError(f"surface must be 'auto', 'desktop_display', or 'browser_page', got {surface!r}")
            params.append(("surface", surf_norm))
        if target_id is not None:
            tid = _validate_path_segment(target_id, "target_id")
            if len(tid) > 128:
                raise ValueError("target_id must be at most 128 characters")
            params.append(("target_id", tid))

        path = (
            f"/composable/workspaces/{urllib.parse.quote(ws_id, safe='')}"
            f"/slots/{urllib.parse.quote(slot_cap, safe='')}/frame"
        )
        if params:
            path = f"{path}?{urllib.parse.urlencode(params)}"

        req_headers: dict[str, str] = {
            "Accept": "image/webp" if fmt_norm == "webp" else "image/png",
        }
        if self.api_token:
            req_headers["Authorization"] = f"Bearer {self.api_token}"
        if if_match_hdr is not None:
            req_headers["If-Match"] = if_match_hdr
        if if_none_match is not None and if_none_match.strip():
            req_headers["If-None-Match"] = if_none_match.strip()

        req = urllib.request.Request(
            url=f"{self.endpoint}{path}",
            headers=req_headers,
            method="GET",
        )
        effective_timeout = self.timeout if timeout is None else timeout
        max_frame_bytes = 2 * 1024 * 1024

        def _parse_frame(status: int, raw: bytes, hdrs: dict[str, str]) -> SlotFrameResult:
            ct = hdrs.get("content-type", "").split(";", 1)[0].strip().lower()
            resolved_fmt = "webp" if ct == "image/webp" else ("png" if ct == "image/png" else (fmt_norm or "png"))
            return SlotFrameResult(
                data=raw,
                content_type=ct or (f"image/{resolved_fmt}"),
                format=resolved_fmt,
                generation=int(hdrs.get("x-sandbox-generation") or 0),
                slot_generation=int(hdrs.get("x-sandbox-slot-generation") or 0),
                frame_seq=int(hdrs.get("x-sandbox-frame-seq") or 0),
                captured_at=hdrs.get("x-sandbox-captured-at", ""),
                etag=hdrs.get("etag"),
                not_modified=(status == 304),
                surface=hdrs.get("x-sandbox-frame-surface", ""),
                width=int(hdrs.get("x-sandbox-frame-width") or 0),
                height=int(hdrs.get("x-sandbox-frame-height") or 0),
                target_id=hdrs.get("x-sandbox-target-id") or None,
            )

        try:
            with self._open(req, timeout=effective_timeout, allow_redirects=False) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.read(max_frame_bytes + 1)
                if len(raw) > max_frame_bytes:
                    raise SandboxError(resp.status, "captured frame exceeds 2 MiB client ceiling")
                return _parse_frame(resp.status, raw, resp_headers)
        except urllib.error.HTTPError as exc:
            resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else ())}
            if exc.code == 304:
                exc.close()
                return _parse_frame(304, b"", resp_headers)
            try:
                raw_err = exc.read(65536).decode("utf-8", errors="replace")
            finally:
                exc.close()
            try:
                parsed = json.loads(raw_err) if raw_err else None
            except json.JSONDecodeError:
                parsed = raw_err
            raise SandboxError(exc.code, raw_err or exc.reason, payload=parsed) from exc

    def issue_composable_connection(
        self,
        workspace_id: str,
        slot: str,
        *,
        protocol_profile: str,
        access_mode: str = "view",
        expected_generation: int | None = None,
        expected_slot_generation: int | None = None,
        if_match: str | int | None = None,
        expires_in_seconds: int | None = None,
        control_lease_id: str | None = None,
        control_lease_ttl_seconds: int | None = None,
        takeover: bool = False,
    ) -> ComposableLiveConnection:
        """Mint one short-lived single-use live stream connection grant (compatible with SandboxViewer.fromGrant())."""
        wid = _validate_path_segment(workspace_id, "workspace_id")
        cap = _validate_capability_id(slot, "slot")
        proto = protocol_profile.strip()
        if proto not in ("product-rfb.v1", "product-terminal.v1", "product-browser-live.v1", "product-desktop.v1"):
            raise ValueError(f"unsupported protocol_profile {protocol_profile!r}")
        mode = access_mode.strip()
        if mode not in ("view", "control"):
            raise ValueError(f"access_mode must be 'view' or 'control', got {access_mode!r}")

        payload: dict[str, Any] = {
            "access_mode": mode,
            "protocol_profile": proto,
        }
        exp_gen = _validate_positive_generation(expected_generation, "expected_generation")
        if exp_gen is not None:
            payload["expected_generation"] = exp_gen
        exp_slot_gen = _validate_positive_generation(expected_slot_generation, "expected_slot_generation")
        if exp_slot_gen is not None:
            payload["expected_slot_generation"] = exp_slot_gen
        if expires_in_seconds is not None:
            if isinstance(expires_in_seconds, bool) or not isinstance(expires_in_seconds, int) or expires_in_seconds < 10 or expires_in_seconds > 300:
                raise ValueError("expires_in_seconds must be an integer between 10 and 300")
            payload["expires_in_seconds"] = expires_in_seconds
        if control_lease_id is not None and control_lease_id.strip():
            payload["control_lease_id"] = _validate_path_segment(control_lease_id.strip(), "control_lease_id")
        if control_lease_ttl_seconds is not None:
            if isinstance(control_lease_ttl_seconds, bool) or not isinstance(control_lease_ttl_seconds, int) or control_lease_ttl_seconds < 5 or control_lease_ttl_seconds > 120:
                raise ValueError("control_lease_ttl_seconds must be an integer between 5 and 120")
            payload["control_lease_ttl_seconds"] = control_lease_ttl_seconds
        if takeover:
            payload["takeover"] = True

        headers: dict[str, str] = {}
        if_match_hdr = _format_if_match(if_match)
        if if_match_hdr is not None:
            headers["If-Match"] = if_match_hdr
        raw = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(wid, safe='')}/slots/{urllib.parse.quote(cap, safe='')}/connections",
            body=payload,
            headers=headers or None,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid live connection payload: {raw!r}")
        return ComposableLiveConnection.from_dict(data)

    def revoke_composable_connection(self, connection_id: str) -> ComposableConnectionRevokeResult:
        """Immediately revoke a live connection grant and sever its active WS/WebRTC stream."""
        cid = _validate_path_segment(connection_id, "connection_id")
        raw = self._request("DELETE", f"/composable/connections/{urllib.parse.quote(cid, safe='')}")
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid connection revoke payload: {raw!r}")
        return ComposableConnectionRevokeResult(
            connection_id=str(data.get("connection_id", cid)),
            revoked=bool(data.get("revoked", True)),
        )

    def acquire_composable_control_lease(
        self,
        workspace_id: str,
        slot: str,
        *,
        expected_generation: int | None = None,
        expected_slot_generation: int | None = None,
        if_match: str | int | None = None,
        ttl_seconds: int | None = None,
        force: bool = False,
    ) -> ComposableControlLease:
        """Acquire (or forcefully take over) the exclusive short-TTL ControlLease for a live slot."""
        wid = _validate_path_segment(workspace_id, "workspace_id")
        cap = _validate_capability_id(slot, "slot")
        payload: dict[str, Any] = {}
        exp_gen = _validate_positive_generation(expected_generation, "expected_generation")
        if exp_gen is not None:
            payload["expected_generation"] = exp_gen
        exp_slot_gen = _validate_positive_generation(expected_slot_generation, "expected_slot_generation")
        if exp_slot_gen is not None:
            payload["expected_slot_generation"] = exp_slot_gen
        if ttl_seconds is not None:
            if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 5 or ttl_seconds > 120:
                raise ValueError("ttl_seconds must be an integer between 5 and 120")
            payload["ttl_seconds"] = ttl_seconds
        if force:
            payload["force"] = True
        headers: dict[str, str] = {}
        if_match_hdr = _format_if_match(if_match)
        if if_match_hdr is not None:
            headers["If-Match"] = if_match_hdr
        raw = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(wid, safe='')}/slots/{urllib.parse.quote(cap, safe='')}/control-leases",
            body=payload,
            headers=headers or None,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid control lease payload: {raw!r}")
        return ComposableControlLease.from_dict(data)

    def renew_composable_control_lease(
        self,
        control_lease_id: str,
        *,
        ttl_seconds: int | None = None,
    ) -> ComposableControlLease:
        """Renew an active ControlLease held by the calling principal."""
        lid = _validate_path_segment(control_lease_id, "control_lease_id")
        payload: dict[str, Any] = {}
        if ttl_seconds is not None:
            if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 5 or ttl_seconds > 120:
                raise ValueError("ttl_seconds must be an integer between 5 and 120")
            payload["ttl_seconds"] = ttl_seconds
        raw = self._request(
            "POST",
            f"/composable/control-leases/{urllib.parse.quote(lid, safe='')}/renew",
            body=payload,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid control lease renew payload: {raw!r}")
        return ComposableControlLease.from_dict(data)

    def release_composable_control_lease(self, control_lease_id: str) -> ComposableControlLeaseReleaseResult:
        """Release an active ControlLease and immediately sever control-mode streams bound to it."""
        lid = _validate_path_segment(control_lease_id, "control_lease_id")
        raw = self._request("DELETE", f"/composable/control-leases/{urllib.parse.quote(lid, safe='')}")
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid control lease release payload: {raw!r}")
        return ComposableControlLeaseReleaseResult(
            control_lease_id=str(data.get("control_lease_id", lid)),
            released=bool(data.get("released", True)),
        )

    def start_slot_recording(
        self,
        workspace_id: str,
        slot: str,
        *,
        idempotency_key: str | None = None,
        profile: str | None = None,
        surface: str | None = None,
        width: int | None = None,
        height: int | None = None,
        fps: int | None = None,
        bitrate_kbps: int | None = None,
        keyframe_interval_seconds: int | None = None,
        max_duration_seconds: int | None = None,
        max_bytes: int | None = None,
        retention_seconds: int | None = None,
        expected_workspace_generation: int | None = None,
        expected_slot_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableRecording:
        """Start an independent slot-level bypass continuous recording."""
        wid = _validate_path_segment(workspace_id, "workspace_id")
        cap = _validate_capability_id(slot, "slot")
        payload: dict[str, Any] = {}
        if profile is not None:
            payload["profile"] = profile
        if surface is not None:
            payload["surface"] = surface
        if width is not None:
            payload["width"] = int(width)
        if height is not None:
            payload["height"] = int(height)
        if fps is not None:
            payload["fps"] = int(fps)
        if bitrate_kbps is not None:
            payload["bitrate_kbps"] = int(bitrate_kbps)
        if keyframe_interval_seconds is not None:
            payload["keyframe_interval_seconds"] = int(keyframe_interval_seconds)
        if max_duration_seconds is not None:
            payload["max_duration_seconds"] = int(max_duration_seconds)
        if max_bytes is not None:
            payload["max_bytes"] = int(max_bytes)
        if retention_seconds is not None:
            payload["retention_seconds"] = int(retention_seconds)
        exp_ws = _validate_positive_generation(
            expected_workspace_generation, "expected_workspace_generation"
        )
        if exp_ws is not None:
            payload["expected_workspace_generation"] = exp_ws
        exp_slot = _validate_positive_generation(
            expected_slot_generation, "expected_slot_generation"
        )
        if exp_slot is not None:
            payload["expected_slot_generation"] = exp_slot
        headers: dict[str, str] = {}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key.strip()
        if_match_hdr = _format_if_match(if_match)
        if if_match_hdr is not None:
            headers["If-Match"] = if_match_hdr
        raw = self._request(
            "POST",
            f"/composable/workspaces/{urllib.parse.quote(wid, safe='')}/slots/{urllib.parse.quote(cap, safe='')}/recordings",
            body=payload,
            headers=headers or None,
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid recording payload: {raw!r}")
        return ComposableRecording.from_dict(data)

    def get_recording(self, recording_id: str) -> ComposableRecording:
        """Inspect status, media clock anchor, progress, and media metadata of a recording."""
        rid = _validate_path_segment(recording_id, "recording_id")
        raw = self._request(
            "GET",
            f"/composable/recordings/{urllib.parse.quote(rid, safe='')}",
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid recording payload: {raw!r}")
        return ComposableRecording.from_dict(data)

    def list_workspace_recordings(
        self,
        workspace_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> ComposableRecordingList:
        """List tenant-scoped recordings for a workspace with cursor pagination."""
        wid = _validate_path_segment(workspace_id, "workspace_id")
        params: dict[str, str] = {}
        if limit is not None:
            params["limit"] = str(int(limit))
        if cursor:
            params["cursor"] = cursor
        qs = f"?{urllib.parse.urlencode(params)}" if params else ""
        raw = self._request(
            "GET",
            f"/composable/workspaces/{urllib.parse.quote(wid, safe='')}/recordings{qs}",
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid recording list payload: {raw!r}")
        items = data.get("recordings") or ()
        return ComposableRecordingList(
            recordings=tuple(
                ComposableRecording.from_dict(item) for item in items if isinstance(item, dict)
            ),
            next_cursor=str(data.get("next_cursor", "") or ""),
        )

    def sample_recording_clock(self, recording_id: str) -> ComposableRecordingClock:
        """Sample the recording's same-source monotonic media clock."""
        rid = _validate_path_segment(recording_id, "recording_id")
        raw = self._request(
            "GET",
            f"/composable/recordings/{urllib.parse.quote(rid, safe='')}/clock",
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid recording clock payload: {raw!r}")
        return ComposableRecordingClock.from_dict(data)

    def finalize_recording(self, recording_id: str) -> ComposableRecording:
        """Idempotently seal a recording and produce its Seekable VP8 WebM artifact."""
        rid = _validate_path_segment(recording_id, "recording_id")
        raw = self._request(
            "POST",
            f"/composable/recordings/{urllib.parse.quote(rid, safe='')}/finalize",
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if not isinstance(data, dict):
            raise RuntimeError(f"sandbox returned invalid recording finalize payload: {raw!r}")
        return ComposableRecording.from_dict(data)

    def head_recording_video(
        self,
        recording_id: str,
        *,
        byte_range: str | None = None,
        if_range: str | None = None,
        timeout: float | None = None,
    ) -> ComposableRecordingVideoResponse:
        """Issue a HEAD request against /composable/recordings/{recording_id}/video."""
        return self._fetch_recording_video(
            "HEAD",
            recording_id,
            byte_range=byte_range,
            if_range=if_range,
            dest=None,
            timeout=timeout,
        )

    def download_recording_video(
        self,
        recording_id: str,
        *,
        byte_range: str | None = None,
        if_range: str | None = None,
        dest: Any | None = None,
        chunk_size: int = 65536,
        max_memory_bytes: int | None = 64 * 1024 * 1024,
        timeout: float | None = None,
    ) -> ComposableRecordingVideoResponse:
        """Stream or range-read a finalized Seekable WebM video.

        Pass a binary writable file-like object via ``dest`` to stream large videos
        with O(1) memory; when ``dest`` is omitted, response bytes are returned in
        ``result.data`` up to ``max_memory_bytes`` (default 64 MiB).
        """
        return self._fetch_recording_video(
            "GET",
            recording_id,
            byte_range=byte_range,
            if_range=if_range,
            dest=dest,
            chunk_size=chunk_size,
            max_memory_bytes=max_memory_bytes,
            timeout=timeout,
        )

    def _fetch_recording_video(
        self,
        method: str,
        recording_id: str,
        *,
        byte_range: str | None,
        if_range: str | None,
        dest: Any | None,
        chunk_size: int = 65536,
        max_memory_bytes: int | None = 64 * 1024 * 1024,
        timeout: float | None = None,
    ) -> ComposableRecordingVideoResponse:
        rid = _validate_path_segment(recording_id, "recording_id")
        if max_memory_bytes is not None and (
            isinstance(max_memory_bytes, bool)
            or not isinstance(max_memory_bytes, int)
            or max_memory_bytes <= 0
        ):
            raise ValueError("max_memory_bytes must be a positive integer or None")
        url = f"{self.endpoint}/composable/recordings/{urllib.parse.quote(rid, safe='')}/video"
        headers: dict[str, str] = {}
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        if byte_range:
            headers["Range"] = byte_range
        if if_range:
            headers["If-Range"] = if_range

        req = urllib.request.Request(url, method=method, headers=headers)
        try:
            with self._open(req, timeout=self.timeout if timeout is None else timeout, allow_redirects=False) as resp:
                status = int(resp.status)
                ct = str(resp.headers.get("Content-Type", "video/webm"))
                cl_raw = resp.headers.get("Content-Length")
                expected_len: int | None = None
                if cl_raw is not None:
                    cl_clean = cl_raw.strip()
                    if not cl_clean.isdigit():
                        raise OSError(f"invalid Content-Length header: {cl_raw!r}")
                    expected_len = int(cl_clean)
                cl = expected_len or 0
                etag = str(resp.headers.get("ETag", "") or "")
                cr = str(resp.headers.get("Content-Range", "") or "")
                ar = str(resp.headers.get("Accept-Ranges", "") or "")
                if method == "HEAD":
                    return ComposableRecordingVideoResponse(
                        status=status,
                        content_type=ct,
                        content_length=cl,
                        etag=etag,
                        content_range=cr,
                        accept_ranges=ar,
                    )
                if dest is not None:
                    written = 0
                    while True:
                        chunk = resp.read(max(4096, chunk_size))
                        if not chunk:
                            break
                        mv = memoryview(chunk)
                        off = 0
                        while off < len(mv):
                            n = dest.write(mv[off:])
                            if n is None or n <= 0:
                                raise OSError(
                                    f"short write to destination stream at offset {written + off}"
                                )
                            off += int(n)
                        written += len(chunk)
                    if expected_len is not None and written != expected_len:
                        raise OSError(
                            f"truncated recording video download: received {written} of {expected_len} bytes"
                        )
                    return ComposableRecordingVideoResponse(
                        status=status,
                        content_type=ct,
                        content_length=expected_len if expected_len is not None else written,
                        etag=etag,
                        content_range=cr,
                        accept_ranges=ar,
                        bytes_written=written,
                    )
                if max_memory_bytes is not None and expected_len is not None and expected_len > max_memory_bytes:
                    raise ValueError(
                        f"recording video size ({expected_len} bytes) exceeds max_memory_bytes ({max_memory_bytes}); pass dest= to stream to disk"
                    )
                buf = bytearray()
                step = max(4096, chunk_size)
                while True:
                    chunk = resp.read(step)
                    if not chunk:
                        break
                    if max_memory_bytes is not None and len(buf) + len(chunk) > max_memory_bytes:
                        raise ValueError(
                            f"recording video response exceeds max_memory_bytes ({max_memory_bytes}); pass dest= to stream to disk"
                        )
                    buf.extend(chunk)
                raw_bytes = bytes(buf)
                if expected_len is not None and len(raw_bytes) != expected_len:
                    raise OSError(
                        f"truncated recording video download: received {len(raw_bytes)} of {expected_len} bytes"
                    )
                return ComposableRecordingVideoResponse(
                    status=status,
                    content_type=ct,
                    content_length=expected_len if expected_len is not None else len(raw_bytes),
                    etag=etag,
                    content_range=cr,
                    accept_ranges=ar,
                    bytes_written=len(raw_bytes),
                    data=raw_bytes,
                )
        except urllib.error.HTTPError as exc:
            raw_err = exc.read(65536).decode("utf-8", errors="replace")
            parsed: Any = raw_err or None
            if raw_err:
                try:
                    parsed = json.loads(raw_err)
                except ValueError:
                    parsed = raw_err
            raise SandboxError(exc.code, raw_err or exc.reason, parsed) from exc

    def delete_recording(self, recording_id: str) -> ComposableRecordingDeleteResult:
        """Immediately revoke access, stop active capture, and purge recording storage."""
        rid = _validate_path_segment(recording_id, "recording_id")
        raw = self._request(
            "DELETE",
            f"/composable/recordings/{urllib.parse.quote(rid, safe='')}",
            allow_redirects=False,
        )
        data = _unwrap_envelope(raw)
        if (
            not isinstance(data, dict)
            or data.get("deleted") is not True
            or data.get("state") != "deleted"
            or data.get("recording_id") != rid
        ):
            raise RuntimeError(f"sandbox returned invalid recording delete confirmation: {raw!r}")
        return ComposableRecordingDeleteResult(
            recording_id=rid,
            state="deleted",
            deleted=True,
        )


class SandboxSession:
    """High-level command and workspace file operations bound to one sandbox instance."""

    def __init__(self, sandbox_id: str, client: SandboxClient) -> None:
        self.id = sandbox_id
        self._client = client
        self._io_lock = threading.Lock()

    def exec_raw(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
    ) -> ExecResult:
        res = self._client.exec_command(
            self.id,
            command,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
        )
        if isinstance(res, dict):
            data = res.get("data", res)
            if isinstance(data, dict):
                return ExecResult(
                    stdout=str(data.get("stdout", "")),
                    stderr=str(data.get("stderr", "")),
                    exit_code=int(data.get("exit_code", 0)),
                )
        return ExecResult(stdout=str(res), stderr="", exit_code=0)

    def execute_command(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
    ) -> str:
        result = self.exec_raw(
            command,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
        )
        return f"{result.stdout}{result.stderr}"

    def _native_read_bytes(self, target: str, *, max_bytes: int | None) -> bytes:
        res = self._client.read_instance_file(self.id, target, max_bytes=max_bytes)
        return res.data

    def _native_write_bytes(
        self, target: str, data: bytes, *, append: bool, mode: int | str | None = None
    ) -> None:
        self._client.write_instance_file(self.id, target, data, append=append, mode=mode)

    def _native_delete_file(self, target: str, *, ignore_missing: bool = False) -> bool:
        res = self._client.delete_instance_file(self.id, target, ignore_missing=ignore_missing)
        return res.deleted

    def _has_native_file_api(self, op: str) -> bool:
        mapping = {
            "read": "read_instance_file",
            "write": "write_instance_file",
            "delete": "delete_instance_file",
            "upload_archive": "upload_instance_archive",
            "download_archive": "download_instance_archive",
        }
        return callable(getattr(self._client, mapping[op], None))

    def _upload_archive_unchecked(
        self,
        dest: str,
        archive_bytes: bytes,
        *,
        replace: Sequence[str] | None = None,
        read_only: bool = False,
        gzipped: bool = False,
    ) -> ArchiveUploadResult:
        return self._client.upload_instance_archive(
            self.id,
            dest,
            archive_bytes,
            replace=replace,
            read_only=read_only,
            gzipped=gzipped,
        )

    def _download_archive_unchecked(
        self,
        path: str,
        *,
        max_bytes: int | None = None,
        max_files: int | None = None,
    ) -> ArchiveDownloadResult:
        return self._client.download_instance_archive(
            self.id,
            path,
            max_bytes=max_bytes,
            max_files=max_files,
        )

    def _read_bytes_via_exec(self, target: str, *, max_bytes: int | None) -> bytes:
        quoted = shlex.quote(target)
        probe_cmd = (
            f"if [ ! -e {quoted} ]; then echo MISSING; exit 0; fi; "
            f"if [ -d {quoted} ]; then echo ISDIR; exit 0; fi; "
            f"if [ ! -r {quoted} ]; then echo NOREAD; exit 0; fi; "
            f"wc -c < {quoted}"
        )
        probe = self.exec_raw(probe_cmd)
        if probe.exit_code != 0:
            raise OSError(f"failed to stat {target!r}: {probe.stderr.strip() or f'exit {probe.exit_code}'}")
        status = probe.stdout.strip()
        if status == "MISSING":
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", target)
        if status == "ISDIR":
            raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
        if status == "NOREAD":
            raise PermissionError(errno.EACCES, "Permission denied", target)
        size = int(status)
        if max_bytes is not None and size > max_bytes:
            raise OSError(errno.EFBIG, f"file exceeds limit of {max_bytes} bytes ({size} bytes)", target)
        if size == 0:
            return b""

        chunks: list[bytes] = []
        offset = 0
        while offset < size:
            to_read = min(_READ_CHUNK_RAW_BYTES, size - offset)
            skip_blocks = offset // 4096
            count_blocks = (to_read + 4095) // 4096
            cmd = (
                f"dd if={quoted} bs=4096 skip={skip_blocks} count={count_blocks} 2>/dev/null "
                f"| base64 | tr -d '\\n'"
            )
            res = self.exec_raw(cmd)
            if res.exit_code != 0:
                raise OSError(f"failed to read {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
            try:
                raw = base64.b64decode(res.stdout.encode("ascii"), validate=True)
            except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
                raise OSError(f"invalid base64 chunk while reading {target!r} at offset {offset}: {exc}") from exc
            if len(raw) != to_read:
                raise OSError(
                    f"chunk length mismatch on {target!r} at offset {offset}: expected {to_read} bytes, got {len(raw)}"
                )
            chunks.append(raw)
            offset += len(raw)
        result = b"".join(chunks)
        if len(result) != size:
            raise OSError(f"incomplete read on {target!r}: expected {size} bytes, got {len(result)}")
        return result

    def _read_bytes_unchecked(self, target: str, *, max_bytes: int | None) -> bytes:
        if _is_native_file_path(target, allow_root=False) and self._has_native_file_api("read"):
            try:
                return self._native_read_bytes(target, max_bytes=max_bytes)
            except SandboxError as exc:
                if not _is_file_transfer_unsupported(exc):
                    mapped = _map_file_transfer_error(exc, target)
                    if mapped is not None:
                        raise mapped from exc
                    raise
        return self._read_bytes_via_exec(target, max_bytes=max_bytes)

    def _write_bytes_via_exec(self, target: str, data: bytes, *, append: bool) -> None:
        parent = posixpath.dirname(target)
        quoted_parent = shlex.quote(parent)
        quoted_target = shlex.quote(target)
        with self._io_lock:
            if append:
                if not data:
                    res = self.exec_raw(
                        f"if [ -d {quoted_target} ]; then exit 21; fi; mkdir -p -- {quoted_parent} && : >> {quoted_target}"
                    )
                    if res.exit_code == 21:
                        raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                    if res.exit_code != 0:
                        raise OSError(f"failed to write {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
                    return
                first = True
                for offset in range(0, len(data), _WRITE_CHUNK_RAW_BYTES):
                    chunk = data[offset : offset + _WRITE_CHUNK_RAW_BYTES]
                    encoded = base64.b64encode(chunk).decode("ascii")
                    prefix = (
                        f"if [ -d {quoted_target} ]; then exit 21; fi; mkdir -p -- {quoted_parent} && "
                        if first
                        else ""
                    )
                    cmd = f"{prefix}printf %s {shlex.quote(encoded)} | base64 -d >> {quoted_target}"
                    res = self.exec_raw(cmd)
                    if res.exit_code == 21:
                        raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                    if res.exit_code != 0:
                        raise OSError(f"failed to write {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
                    first = False
                return

            # Non-append writes stage into a sibling temporary file, verify total
            # byte count, verify target is not a directory, and atomically rename
            # onto target so partial chunk failures never corrupt an existing file.
            tmp_target = posixpath.join(parent, f".sandbox-tmp-{uuid.uuid4().hex[:12]}")
            quoted_tmp = shlex.quote(tmp_target)
            created_tmp = False
            try:
                if not data:
                    created_tmp = True
                    res = self.exec_raw(
                        f"if [ -d {quoted_target} ]; then exit 21; fi; "
                        f"mkdir -p -- {quoted_parent} && : > {quoted_tmp} && mv -f -- {quoted_tmp} {quoted_target}"
                    )
                    if res.exit_code == 21:
                        created_tmp = False
                        raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                    if res.exit_code != 0:
                        raise OSError(f"failed to write {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
                    created_tmp = False
                    return

                first = True
                for offset in range(0, len(data), _WRITE_CHUNK_RAW_BYTES):
                    chunk = data[offset : offset + _WRITE_CHUNK_RAW_BYTES]
                    encoded = base64.b64encode(chunk).decode("ascii")
                    op = ">" if first else ">>"
                    prefix = (
                        f"if [ -d {quoted_target} ]; then exit 21; fi; mkdir -p -- {quoted_parent} && "
                        if first
                        else ""
                    )
                    cmd = f"{prefix}printf %s {shlex.quote(encoded)} | base64 -d {op} {quoted_tmp}"
                    created_tmp = True
                    res = self.exec_raw(cmd)
                    if res.exit_code == 21:
                        created_tmp = False
                        raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                    if res.exit_code != 0:
                        raise OSError(f"failed to write {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
                    first = False

                commit = self.exec_raw(
                    f'if [ -d {quoted_target} ]; then exit 21; fi; '
                    f'test "$(wc -c < {quoted_tmp})" -eq {len(data)} && mv -f -- {quoted_tmp} {quoted_target}'
                )
                if commit.exit_code == 21:
                    raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
                if commit.exit_code != 0:
                    raise OSError(
                        f"failed to commit write to {target!r}: {commit.stderr.strip() or f'exit {commit.exit_code}'}"
                    )
                created_tmp = False
            except BaseException:
                if created_tmp:
                    try:
                        self.exec_raw(f"rm -f -- {quoted_tmp}")
                    except Exception:
                        pass
                raise

    def _write_bytes_unchecked(
        self, target: str, data: bytes, *, append: bool, mode: int | str | None = None
    ) -> None:
        if _is_native_file_path(target, allow_root=False) and self._has_native_file_api("write"):
            try:
                self._native_write_bytes(target, data, append=append, mode=mode)
                return
            except SandboxError as exc:
                if not _is_file_transfer_unsupported(exc):
                    mapped = _map_file_transfer_error(exc, target)
                    if mapped is not None:
                        raise mapped from exc
                    raise
        self._write_bytes_via_exec(target, data, append=append)

    def _delete_file_unchecked(self, target: str, *, ignore_missing: bool = False) -> bool:
        if _is_native_file_path(target, allow_root=False) and self._has_native_file_api("delete"):
            try:
                return self._native_delete_file(target, ignore_missing=ignore_missing)
            except SandboxError as exc:
                if not _is_file_transfer_unsupported(exc):
                    mapped = _map_file_transfer_error(exc, target)
                    if mapped is not None:
                        raise mapped from exc
                    raise
        q = shlex.quote(target)
        if not ignore_missing:
            probe = self.exec_raw(
                f"if [ ! -e {q} ]; then echo MISSING; exit 0; fi; "
                f"if [ -d {q} ]; then echo ISDIR; exit 0; fi; "
                f"if [ -L {q} ]; then echo SYMLINK; exit 0; fi; "
                f"rm -f -- {q}",
                cwd="/",
                timeout_seconds=15,
            )
            if probe.exit_code != 0:
                raise OSError(f"failed to delete {target!r}: {probe.stderr.strip() or f'exit {probe.exit_code}'}")
            status = probe.stdout.strip()
            if status == "MISSING":
                raise FileNotFoundError(errno.ENOENT, "No such file or directory", target)
            if status == "ISDIR":
                raise IsADirectoryError(errno.EISDIR, "Is a directory", target)
            if status == "SYMLINK":
                raise PermissionError(errno.EACCES, "Refusing to delete symlink", target)
            return True
        res = self.exec_raw(f"rm -f -- {q}", cwd="/", timeout_seconds=15)
        if res.exit_code != 0:
            raise OSError(f"failed to delete {target!r}: {res.stderr.strip() or f'exit {res.exit_code}'}")
        return True

    def download_file(self, path: str, *, max_bytes: int | None = DEFAULT_MAX_DOWNLOAD_BYTES) -> bytes:
        if max_bytes is not None and (isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0):
            raise ValueError("max_bytes must be a non-negative integer or None")
        target = normalize_workspace_path(path)
        return self._read_bytes_unchecked(target, max_bytes=max_bytes)

    def read_file(self, path: str) -> str:
        target = normalize_workspace_path(path)
        return self._read_bytes_unchecked(target, max_bytes=DEFAULT_MAX_DOWNLOAD_BYTES).decode("utf-8")

    def write_file(self, path: str, content: str, append: bool = False) -> None:
        target = normalize_workspace_path(path)
        self._write_bytes_unchecked(target, content.encode("utf-8"), append=append)

    def update_file(self, path: str, content: bytes) -> None:
        target = normalize_workspace_path(path)
        self._write_bytes_unchecked(target, content, append=False)

    def delete_file(self, path: str, *, ignore_missing: bool = False) -> bool:
        target = normalize_workspace_path(path)
        return self._delete_file_unchecked(target, ignore_missing=ignore_missing)

    def upload_archive(
        self,
        dest: str,
        archive_bytes: bytes,
        *,
        replace: Sequence[str] | None = None,
        read_only: bool = False,
        gzipped: bool = False,
    ) -> ArchiveUploadResult:
        target = _validate_native_file_path(dest, allow_root=True)
        return self._upload_archive_unchecked(
            target,
            archive_bytes,
            replace=replace,
            read_only=read_only,
            gzipped=gzipped,
        )

    def download_archive(
        self,
        path: str,
        *,
        max_bytes: int | None = None,
        max_files: int | None = None,
    ) -> ArchiveDownloadResult:
        target = _validate_native_file_path(path, allow_root=True)
        return self._download_archive_unchecked(
            target,
            max_bytes=max_bytes,
            max_files=max_files,
        )

    def list_dir(self, path: str, max_depth: int = 2) -> list[str]:
        target = normalize_workspace_path(path)
        depth = max(1, min(int(max_depth), 8))
        out = self.execute_command(f"find {shlex.quote(target)} -maxdepth {depth} -mindepth 1 | sort")
        return [line for line in out.splitlines() if line.strip()]


class ComposableWorkspaceSession(SandboxSession):
    """High-level command, file, slot, code-context, and snapshot session for a composable workspace."""

    def __init__(
        self,
        workspace_id: str,
        client: SandboxClient,
        *,
        default_capability: str = "coding-dev",
        generation: int | None = None,
        etag: str | None = None,
        fence_exec: bool = False,
    ) -> None:
        super().__init__(workspace_id, client)
        self.workspace_id = workspace_id
        self.default_capability = _validate_capability_id(default_capability, "default_capability")
        self._meta_lock = threading.Lock()
        self._fence_exec = fence_exec
        self._generation: int | None = generation
        self._etag: str | None = etag

    @property
    def generation(self) -> int | None:
        with self._meta_lock:
            return self._generation

    @property
    def etag(self) -> str | None:
        with self._meta_lock:
            return self._etag

    def _update_meta(self, generation: int | None, etag: str | None) -> None:
        with self._meta_lock:
            # A late exec or inspect response must not undo a completed restore.
            if self._generation and generation and generation < self._generation:
                return
            if generation is not None and generation > 0:
                self._generation = generation
            if etag is not None:
                self._etag = etag

    def _has_native_file_api(self, op: str) -> bool:
        mapping = {
            "read": "read_workspace_file",
            "write": "write_workspace_file",
            "delete": "delete_workspace_file",
            "upload_archive": "upload_workspace_archive",
            "download_archive": "download_workspace_archive",
        }
        return callable(getattr(self._client, mapping[op], None))

    def _check_generation(self, expected: int | None, observed: int | None) -> None:
        if expected and observed and observed != expected:
            raise SandboxError(409, "workspace generation changed", {"code": "instance.stale_generation"})
        self._update_meta(observed, None)

    def _native_read_bytes(self, target: str, *, max_bytes: int | None) -> bytes:
        expected = self.generation if self._fence_exec else None
        res = self._client.read_workspace_file(
            self.workspace_id,
            target,
            max_bytes=max_bytes,
            capability=self.default_capability,
            expected_generation=expected,
        )
        self._check_generation(expected, res.workspace_generation)
        return res.data

    def _native_write_bytes(
        self, target: str, data: bytes, *, append: bool, mode: int | str | None = None
    ) -> None:
        expected = self.generation if self._fence_exec else None
        res = self._client.write_workspace_file(
            self.workspace_id,
            target,
            data,
            append=append,
            mode=mode,
            capability=self.default_capability,
            expected_generation=expected,
        )
        self._check_generation(expected, res.workspace_generation)

    def _native_delete_file(self, target: str, *, ignore_missing: bool = False) -> bool:
        expected = self.generation if self._fence_exec else None
        res = self._client.delete_workspace_file(
            self.workspace_id,
            target,
            ignore_missing=ignore_missing,
            capability=self.default_capability,
            expected_generation=expected,
        )
        self._check_generation(expected, res.workspace_generation)
        return res.deleted

    def _upload_archive_unchecked(
        self,
        dest: str,
        archive_bytes: bytes,
        *,
        replace: Sequence[str] | None = None,
        read_only: bool = False,
        gzipped: bool = False,
    ) -> ArchiveUploadResult:
        expected = self.generation if self._fence_exec else None
        res = self._client.upload_workspace_archive(
            self.workspace_id,
            dest,
            archive_bytes,
            replace=replace,
            read_only=read_only,
            gzipped=gzipped,
            capability=self.default_capability,
            expected_generation=expected,
        )
        self._check_generation(expected, res.workspace_generation)
        return res

    def _download_archive_unchecked(
        self,
        path: str,
        *,
        max_bytes: int | None = None,
        max_files: int | None = None,
    ) -> ArchiveDownloadResult:
        expected = self.generation if self._fence_exec else None
        res = self._client.download_workspace_archive(
            self.workspace_id,
            path,
            max_bytes=max_bytes,
            max_files=max_files,
            capability=self.default_capability,
            expected_generation=expected,
        )
        self._check_generation(expected, res.workspace_generation)
        return res

    def exec_raw(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        *,
        capability: str | None = None,
    ) -> ExecResult:
        cap = self.default_capability if capability is None else _validate_capability_id(capability)
        expected = self.generation if self._fence_exec else None
        res = self._client.exec_in_workspace(
            self.workspace_id,
            command,
            capability=cap,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            **({"expected_generation": expected} if expected else {}),
        )
        if expected and res.workspace_generation != expected:
            raise SandboxError(409, "workspace generation changed", {"code": "instance.stale_generation"})
        self._update_meta(res.workspace_generation, res.etag)
        return res.result

    def start_exec_job(
        self,
        command: str,
        *,
        capability: str | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: int | None = None,
        idle_timeout_seconds: int | None = None,
        client_call_id: str | None = None,
    ) -> ExecJobSnapshot:
        cap = self.default_capability if capability is None else _validate_capability_id(capability)
        expected = self.generation if self._fence_exec else None
        snap = self._client.start_workspace_exec_job(
            self.workspace_id,
            command,
            capability=cap,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            idle_timeout_seconds=idle_timeout_seconds,
            client_call_id=client_call_id,
            expected_generation=expected,
        )
        self._check_generation(expected, snap.workspace_generation or None)
        return snap

    def list_exec_jobs(
        self,
        *,
        client_call_id: str | None = None,
        after_seq: int = 0,
    ) -> list[ExecJobSnapshot]:
        return self._client.list_workspace_exec_jobs(
            self.workspace_id,
            client_call_id=client_call_id,
            after_seq=after_seq,
        )

    def get_exec_job(self, job_id: str, *, after_seq: int = 0) -> ExecJobSnapshot:
        return self._client.get_workspace_exec_job(self.workspace_id, job_id, after_seq=after_seq)

    def stream_exec_job(
        self, job_id: str, *, after_seq: int = 0, timeout: float | None = None
    ) -> Iterator[ExecStreamEvent]:
        return self._client.stream_workspace_exec_job(
            self.workspace_id, job_id, after_seq=after_seq, timeout=timeout
        )

    def cancel_exec_job(self, job_id: str, *, timeout: float | None = None) -> ExecJobSnapshot:
        return self._client.cancel_workspace_exec_job(self.workspace_id, job_id, timeout=timeout)

    def inspect(self) -> ComposableWorkspace:
        ws = self._client.inspect_workspace(self.workspace_id)
        self._update_meta(ws.generation, ws.etag)
        return ws

    def ensure_capability(
        self,
        capability: str,
        *,
        access_mode: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableEnsureResult:
        ensured = self._client.ensure_capability(
            self.workspace_id,
            capability,
            access_mode=access_mode,
            expected_generation=expected_generation,
            if_match=if_match,
        )
        self._update_meta(ensured.workspace_generation, ensured.etag)
        return ensured

    def attach_slot(
        self,
        capability: str,
        *,
        access_mode: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableSlot:
        return self._client.attach_slot(
            self.workspace_id,
            capability,
            access_mode=access_mode,
            expected_generation=expected_generation,
            if_match=if_match,
        )

    def detach_slot(
        self,
        capability: str,
        *,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableSlotDetachResult:
        return self._client.detach_slot(
            self.workspace_id,
            capability,
            expected_generation=expected_generation,
            if_match=if_match,
        )

    def create_snapshot(
        self,
        *,
        name: str | None = None,
        description: str | None = None,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableSnapshot:
        return self._client.create_snapshot(
            self.workspace_id,
            name=name,
            description=description,
            expected_generation=expected_generation,
            if_match=if_match,
        )

    def list_snapshots(self) -> list[ComposableSnapshot]:
        return self._client.list_snapshots(self.workspace_id)

    def restore_snapshot(
        self,
        snapshot_id: str,
        *,
        expected_generation: int | None = None,
        if_match: str | int | None = None,
    ) -> ComposableSnapshot:
        restored = self._client.restore_snapshot(
            self.workspace_id,
            snapshot_id,
            expected_generation=expected_generation,
            if_match=if_match,
        )
        new_etag = f'"{restored.workspace_generation}"' if restored.workspace_generation > 0 else None
        self._update_meta(restored.workspace_generation, new_etag)
        return restored

    def delete_snapshot(self, snapshot_id: str) -> ComposableSnapshotDeleteResult:
        return self._client.delete_snapshot(snapshot_id)

    def create_code_context(
        self,
        *,
        capability: str | None = None,
        language: str = "python",
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> WorkspaceCodeContextInfo:
        cap = self.default_capability if capability is None else _validate_capability_id(capability)
        info = self._client.create_workspace_code_context(
            self.workspace_id,
            capability=cap,
            language=language,
            cwd=cwd,
            env=env,
        )
        self._update_meta(info.workspace_generation, info.etag)
        return info

    def list_code_contexts(self) -> list[WorkspaceCodeContextInfo]:
        return self._client.list_workspace_code_contexts(self.workspace_id)

    def execute_code(
        self,
        context_id: str,
        code: str,
        *,
        timeout_seconds: int | None = None,
    ) -> WorkspaceCodeExecutionResult:
        return self._client.execute_workspace_code(
            self.workspace_id,
            context_id,
            code,
            timeout_seconds=timeout_seconds,
        )

    def reset_code_context(self, context_id: str) -> WorkspaceCodeContextInfo:
        return self._client.reset_workspace_code_context(self.workspace_id, context_id)

    def delete_code_context(self, context_id: str) -> CodeContextDeleteResult:
        return self._client.delete_workspace_code_context(self.workspace_id, context_id)

    def capture_frame(
        self,
        slot: str,
        *,
        expected_generation: int | None = None,
        expected_slot_generation: int | None = None,
        max_width: int | None = None,
        format: str | None = None,
        surface: str | None = None,
        target_id: str | None = None,
        if_none_match: str | None = None,
    ) -> SlotFrameResult:
        gen = self._generation if expected_generation is None else expected_generation
        return self._client.capture_slot_frame(
            self.workspace_id,
            slot,
            expected_generation=gen,
            expected_slot_generation=expected_slot_generation,
            max_width=max_width,
            format=format,
            surface=surface,
            target_id=target_id,
            if_none_match=if_none_match,
        )


class SandboxManager:
    """Manages keyed single-use sandbox sessions against sandbox."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8080",
        api_token: str | None = None,
        timeout: float = 30.0,
        client: SandboxClient | None = None,
        *,
        ca_file: str | None = None,
        client_cert_file: str | None = None,
        client_key_file: str | None = None,
    ) -> None:
        self._client = client or SandboxClient(
            endpoint=endpoint,
            api_token=api_token,
            timeout=timeout,
            ca_file=ca_file,
            client_cert_file=client_cert_file,
            client_key_file=client_key_file,
        )
        self._lock = threading.Lock()
        self._key_to_sandbox: dict[str, str] = {}
        self._sessions: dict[str, SandboxSession] = {}

    @staticmethod
    def _sandbox_name(session_key: str | None) -> str:
        if not session_key:
            return f"sandbox-ephemeral-{uuid.uuid4().hex[:12]}"
        digest = hashlib.sha256(session_key.encode("utf-8")).hexdigest()[:12]
        return f"sandbox-{digest}"

    def acquire(self, session_key: str | None = None) -> str:
        """Create and start a sandbox session.

        When ``session_key`` is provided, a deterministic named
        ``workspace_volume`` is bound so files persist across turns for that
        key. When ``session_key`` is omitted/empty, an isolated ephemeral
        instance name is generated and ``workspace_volume`` is omitted so no
        persistent named volume is shared or leaked across runs.
        """
        with self._lock:
            if session_key and session_key in self._key_to_sandbox:
                return self._key_to_sandbox[session_key]

        name = self._sandbox_name(session_key)
        spec: dict[str, Any] = {
            "name": name,
            "workload": "shell",
        }
        if session_key:
            spec["workspace_volume"] = f"ws-{name}"
        resp = self._client.create_instance(spec)
        data = resp.get("data", resp) if isinstance(resp, dict) else {}
        sandbox_id = str(data.get("id") or data.get("sandbox_id") or "")
        if not sandbox_id:
            raise RuntimeError(f"sandbox returned no sandbox id: {resp!r}")

        try:
            self._client.start_instance(sandbox_id)
        except Exception:
            try:
                self._client.stop_instance(sandbox_id)
            except Exception:
                pass
            try:
                self._client.remove_instance(sandbox_id)
            except Exception:
                pass
            raise

        session = SandboxSession(sandbox_id, self._client)
        with self._lock:
            self._sessions[sandbox_id] = session
            if session_key:
                self._key_to_sandbox[session_key] = sandbox_id
        return sandbox_id

    def get(self, sandbox_id: str) -> SandboxSession | None:
        with self._lock:
            session = self._sessions.get(sandbox_id)
            if session is not None:
                return session
        try:
            self._client.inspect_instance(sandbox_id)
        except Exception:
            return None
        session = SandboxSession(sandbox_id, self._client)
        with self._lock:
            self._sessions[sandbox_id] = session
        return session

    def release(self, sandbox_id: str) -> None:
        with self._lock:
            self._sessions.pop(sandbox_id, None)
            stale = [k for k, sid in self._key_to_sandbox.items() if sid == sandbox_id]
            for k in stale:
                del self._key_to_sandbox[k]
        try:
            self._client.stop_instance(sandbox_id)
        except SandboxError as exc:
            if exc.status not in (404, 409):
                raise
        try:
            self._client.remove_instance(sandbox_id)
        except SandboxError as exc:
            if exc.status != 404:
                raise
