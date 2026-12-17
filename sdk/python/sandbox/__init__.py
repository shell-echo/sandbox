"""Zero-dependency Python SDK for sandbox."""

from .client import (
    ComposableCapability,
    ComposableGrant,
    ComposableGrantRevokeResult,
    ComposableSlot,
    ComposableSlotDetachResult,
    ComposableWorkspace,
    ComposableWorkspaceDeleteResult,
    ExecResult,
    SandboxClient,
    SandboxError,
    SandboxManager,
    SandboxSession,
    normalize_workspace_path,
)

__all__ = [
    "ComposableCapability",
    "ComposableGrant",
    "ComposableGrantRevokeResult",
    "ComposableSlot",
    "ComposableSlotDetachResult",
    "ComposableWorkspace",
    "ComposableWorkspaceDeleteResult",
    "ExecResult",
    "SandboxManager",
    "SandboxClient",
    "SandboxError",
    "SandboxSession",
    "normalize_workspace_path",
]
