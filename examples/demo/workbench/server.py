#!/usr/bin/env python3
"""Sandbox Interactive Live Workbench Server (Python stdlib only).

Bridges:
  - Real `sandbox serve` (Docker driver, non-root read-only Coding slot)
  - Hardened `sandbox-workbench:local` container running:
      * TigerVNC (Xvnc 30-60fps) + noVNC/websockify (native desktop + full GUI Chromium)
      * Real Linux PTY WebSocket server (`xterm.js` interactive TTY)
      * Simultaneous Chromium CDP (so Agent and Human share the EXACT same browser!)
      * Shared `/mnt/user-data` Docker volume (zero-copy across slots)
  - Clean shadcn/ui Workbench frontend with instant mission cancel/switch,
    live Human Takeover, and 403 Session Revocation fencing.
"""

from __future__ import annotations

import concurrent.futures
import json
import mimetypes
import os
import secrets
import shlex
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

WORKBENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = WORKBENCH_DIR.parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))
sys.path.insert(0, str(WORKBENCH_DIR))

from cdp_session import CDPSession  # noqa: E402
from missions import (  # noqa: E402
    MISSIONS_META,
    MissionCancelledError,
    MissionRunner,
    SessionRevokedError,
)
from sandbox import SandboxClient, SandboxError, SandboxSession  # noqa: E402

XTERM_ASSETS = {
    "/assets/xterm/xterm.js": (
        "/opt/workbench-assets/xterm/node_modules/@xterm/xterm/lib/xterm.js",
        "application/javascript; charset=utf-8",
    ),
    "/assets/xterm/xterm.css": (
        "/opt/workbench-assets/xterm/node_modules/@xterm/xterm/css/xterm.css",
        "text/css; charset=utf-8",
    ),
    "/assets/xterm/addon-fit.js": (
        "/opt/workbench-assets/xterm/node_modules/@xterm/addon-fit/lib/addon-fit.js",
        "application/javascript; charset=utf-8",
    ),
}


class ComposableBridge:
    """Unified capability-slot view with optional live /composable/* orchestration.

    Default mode (`workbench-local`) requires zero extra config and works identically
    on macOS Docker Desktop and Linux: it presents the active Workbench slots
    (`coding` base + `browser` + `desktop`) alongside default-disabled `0/0` optional
    capabilities (`vscode`, `jupyter`).

    When `api_token` is supplied (opt-in on native Linux with `[composable]` enabled),
    it uses `SandboxClient`'s `/composable/*` methods for real capability discovery,
    optimistic `ETag`/`If-Match` slot attach/detach, one-time Web Gateway Grant
    issuance, and immediate revocation.
    """

    _DEFAULT_DESCRIPTIONS = {
        "coding": "Lightweight Linux coding & shell baseline (RO rootfs, 1000:1000)",
        "browser": "Chromium runtime with live CDP and tiered inspection fencing",
        "desktop": "Isolated 30fps XFCE4 cloud desktop (TigerVNC + noVNC)",
        "vscode": "On-demand code-server Web IDE over isolated Linux UDS (0/0 default)",
        "jupyter": "On-demand JupyterLab over isolated Linux UDS (0/0 default)",
    }

    def __init__(
        self,
        *,
        shared_volume: str,
        coding_instance_id: str,
        composable_endpoint: str | None = None,
        api_token: str | None = None,
        workspace_id: str = "ws-workbench",
        client: SandboxClient | None = None,
    ) -> None:
        self.shared_volume = shared_volume
        self.coding_instance_id = coding_instance_id
        self.workspace_id = (workspace_id or "ws-workbench").strip() or "ws-workbench"
        token = (api_token or "").strip() or None
        self.composable_endpoint = (composable_endpoint or "").strip() or None
        self.live_enabled = bool(client is not None or (token and self.composable_endpoint))
        self._client: SandboxClient | None = client
        if self._client is None and self.live_enabled and token and self.composable_endpoint:
            self._client = SandboxClient(endpoint=self.composable_endpoint, api_token=token, timeout=30.0)
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._active_grants: dict[str, dict[str, str]] = {}
        self._grant_versions: dict[str, int] = {}
        self._revoked: bool = False
        self._lease_version: int = 1
        self._inflight_by_version: dict[int, int] = {}
        self._revoke_pool: concurrent.futures.ThreadPoolExecutor | None = (
            concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="wb-revoke")
            if self.live_enabled
            else None
        )

    def mark_revoked(self) -> int:
        with self._lock:
            self._revoked = True
            self._lease_version += 1
            return self._lease_version

    def reset_lease(self) -> int:
        with self._lock:
            self._revoked = False
            self._lease_version += 1
            return self._lease_version

    def close(self) -> None:
        if self._revoke_pool is not None:
            self._revoke_pool.shutdown(wait=False, cancel_futures=True)

    def _default_slots(self) -> list[dict[str, Any]]:
        return [
            {
                "capability": "coding",
                "role": "base",
                "adapter": "exec",
                "state": "ready",
                "active": True,
                "enabled": True,
                "mount_mode": "rw",
                "web_accessible": False,
                "slot_id": self.coding_instance_id,
                "description": self._DEFAULT_DESCRIPTIONS["coding"],
                "managed_by": "sandbox serve (/instances)",
                "can_attach": False,
                "can_detach": False,
                "can_grant": False,
            },
            {
                "capability": "browser",
                "role": "capability",
                "adapter": "cdp",
                "state": "ready",
                "active": True,
                "enabled": True,
                "mount_mode": "rw",
                "web_accessible": False,
                "slot_id": "workbench-chromium-cdp",
                "description": self._DEFAULT_DESCRIPTIONS["browser"],
                "managed_by": "workbench (Chromium CDP)",
                "can_attach": False,
                "can_detach": False,
                "can_grant": False,
            },
            {
                "capability": "desktop",
                "role": "capability",
                "adapter": "desktop",
                "state": "ready",
                "active": True,
                "enabled": True,
                "mount_mode": "rw",
                "web_accessible": False,
                "slot_id": "workbench-xfce-rfb",
                "description": self._DEFAULT_DESCRIPTIONS["desktop"],
                "managed_by": "workbench (30fps XFCE/RFB)",
                "can_attach": False,
                "can_detach": False,
                "can_grant": False,
            },
            {
                "capability": "vscode",
                "role": "optional",
                "adapter": "web-vscode",
                "state": "disabled",
                "active": False,
                "enabled": False,
                "mount_mode": "rw",
                "web_accessible": False,
                "slot_id": "",
                "description": self._DEFAULT_DESCRIPTIONS["vscode"],
                "managed_by": "composable (0/0 on-demand · native Linux UDS)",
                "can_attach": False,
                "can_detach": False,
                "can_grant": False,
            },
            {
                "capability": "jupyter",
                "role": "optional",
                "adapter": "web-jupyter",
                "state": "disabled",
                "active": False,
                "enabled": False,
                "mount_mode": "rw",
                "web_accessible": False,
                "slot_id": "",
                "description": self._DEFAULT_DESCRIPTIONS["jupyter"],
                "managed_by": "composable (0/0 on-demand · native Linux UDS)",
                "can_attach": False,
                "can_detach": False,
                "can_grant": False,
            },
        ]

    def snapshot(self) -> dict[str, Any]:
        if not self.live_enabled or self._client is None:
            slots = self._default_slots()
            ready_count = sum(1 for s in slots if s["state"] == "ready")
            attached_count = sum(1 for s in slots if s["active"])
            return {
                "mode": "workbench-local",
                "live_composable": False,
                "workspace_id": f"local:{self.shared_volume}",
                "workspace_exists": True,
                "generation": None,
                "etag": None,
                "ready_count": ready_count,
                "attached_count": attached_count,
                "active_count": ready_count,
                "total_count": len(slots),
                "slots": slots,
                "active_grants": [],
                "error": "",
            }

        try:
            enabled_caps = self._client.list_capabilities()
            ws = None
            try:
                ws = self._client.inspect_workspace(self.workspace_id)
            except SandboxError as exc:
                if exc.status != 404:
                    raise

            attached_by_cap = {s.capability: s for s in (ws.slots if ws is not None else ())}
            enabled_by_id = {c.id: c for c in enabled_caps}
            ordered_ids: list[str] = []
            for preset in ("coding", "browser", "desktop", "vscode", "jupyter"):
                if preset in enabled_by_id or preset in attached_by_cap or preset in ("coding", "vscode", "jupyter"):
                    ordered_ids.append(preset)
            for cap in enabled_caps:
                if cap.id not in ordered_ids:
                    ordered_ids.append(cap.id)
            for cap_id in attached_by_cap:
                if cap_id not in ordered_ids:
                    ordered_ids.append(cap_id)

            slots: list[dict[str, Any]] = []
            for cap_id in ordered_ids:
                spec = enabled_by_id.get(cap_id)
                attached = attached_by_cap.get(cap_id)
                role = "base" if cap_id == "coding" else ("optional" if cap_id in ("vscode", "jupyter") else "capability")
                if attached is not None:
                    is_ready = attached.state == "ready"
                    slots.append(
                        {
                            "capability": cap_id,
                            "role": role,
                            "adapter": spec.adapter if spec else ("web-" + cap_id if attached.web_accessible else "exec"),
                            "state": attached.state,
                            "access_mode": attached.access_mode,
                            "supported_access_modes": list(spec.supported_access_modes) if spec and spec.supported_access_modes else ["view", "control"],
                            "active": is_ready,
                            "attached": True,
                            "enabled": True,
                            "mount_mode": "ro" if attached.access_mode == "view" else (spec.workspace_mount_mode if spec else "rw"),
                            "web_accessible": attached.web_accessible,
                            "slot_id": attached.slot_id,
                            "description": (spec.description if spec and spec.description else self._DEFAULT_DESCRIPTIONS.get(cap_id, "Declarative composable capability")),
                            "managed_by": "sandbox serve (/composable)",
                            "can_attach": False,
                            "can_detach": True,
                            "can_grant": attached.web_accessible and is_ready,
                        }
                    )
                elif spec is not None:
                    slots.append(
                        {
                            "capability": cap_id,
                            "role": role,
                            "adapter": spec.adapter,
                            "state": "available",
                            "access_mode": "",
                            "supported_access_modes": list(spec.supported_access_modes) if spec.supported_access_modes else ["view", "control"],
                            "active": False,
                            "attached": False,
                            "enabled": True,
                            "mount_mode": spec.workspace_mount_mode,
                            "web_accessible": spec.web_accessible,
                            "slot_id": "",
                            "description": spec.description or self._DEFAULT_DESCRIPTIONS.get(cap_id, "Declarative composable capability"),
                            "managed_by": "sandbox serve (/composable · 0/0 on-demand)",
                            "can_attach": True,
                            "can_detach": False,
                            "can_grant": False,
                        }
                    )
                else:
                    slots.append(
                        {
                            "capability": cap_id,
                            "role": role,
                            "adapter": "web-" + cap_id if cap_id in ("vscode", "jupyter") else "exec",
                            "state": "disabled",
                            "active": False,
                            "attached": False,
                            "enabled": False,
                            "mount_mode": "rw",
                            "web_accessible": False,
                            "slot_id": "",
                            "description": self._DEFAULT_DESCRIPTIONS.get(cap_id, "Disabled capability"),
                            "managed_by": "composable (disabled in config.toml)",
                            "can_attach": False,
                            "can_detach": False,
                            "can_grant": False,
                        }
                    )

            with self._lock:
                grants = list(self._active_grants.values())

            ready_count = sum(1 for s in slots if s["state"] == "ready")
            attached_count = sum(1 for s in slots if s.get("attached"))
            return {
                "mode": "composable-live",
                "live_composable": True,
                "workspace_id": self.workspace_id,
                "workspace_exists": ws is not None,
                "generation": ws.generation if ws is not None else None,
                "etag": ws.etag if ws is not None else None,
                "ready_count": ready_count,
                "attached_count": attached_count,
                "active_count": ready_count,
                "total_count": len(slots),
                "slots": slots,
                "active_grants": grants,
                "error": "",
            }
        except Exception as exc:
            with self._lock:
                grants = list(self._active_grants.values())
            return {
                "mode": "composable-live",
                "live_composable": True,
                "workspace_id": self.workspace_id,
                "workspace_exists": False,
                "generation": None,
                "etag": None,
                "ready_count": 0,
                "attached_count": 0,
                "active_count": 0,
                "total_count": 0,
                "slots": [],
                "active_grants": grants,
                "error": str(exc),
            }

    def attach(self, capability: str, access_mode: str | None = None) -> dict[str, Any]:
        if not self.live_enabled or self._client is None:
            raise RuntimeError("Live /composable/* bridge is not configured (set SANDBOX_COMPOSABLE_ENDPOINT and SANDBOX_COMPOSABLE_TOKEN)")
        cap = capability.strip()
        if not cap:
            raise ValueError("capability is required")
        mode = (access_mode or "").strip() or None
        if mode is not None and mode not in ("view", "control"):
            raise ValueError(f"invalid access_mode {mode!r}; expected 'view' or 'control'")
        try:
            ws = self._client.inspect_workspace(self.workspace_id)
        except SandboxError as exc:
            if exc.status != 404:
                raise
            if mode == "view" and cap == "coding":
                raise ValueError(
                    "cannot attach base 'coding' capability with access_mode='view' before workspace creation"
                )
            if mode is not None and cap != "coding":
                ws = self._client.create_workspace(self.workspace_id, ["coding"])
            else:
                initial = ["coding"] if cap == "coding" else ["coding", cap]
                ws = self._client.create_workspace(self.workspace_id, initial)
                created = next((s for s in ws.slots if s.capability == cap), None)
                actual_mode = created.access_mode if created is not None else ""
                if mode is not None and actual_mode != mode:
                    raise RuntimeError(
                        f"workspace creation returned access_mode={actual_mode!r} for '{cap}', expected {mode!r}"
                    )
                return {
                    "ok": True,
                    "workspace_id": ws.id,
                    "generation": ws.generation,
                    "etag": ws.etag,
                    "capability": cap,
                    "slot_id": created.slot_id if created is not None else "",
                    "access_mode": actual_mode,
                    "state": created.state if created is not None else "",
                    "web_accessible": created.web_accessible if created is not None else False,
                }

        slot = self._client.attach_slot(
            self.workspace_id,
            cap,
            access_mode=mode,
            expected_generation=ws.generation,
            if_match=ws.etag or ws.generation,
        )
        return {
            "ok": True,
            "workspace_id": self.workspace_id,
            "generation": ws.generation,
            "capability": slot.capability,
            "slot_id": slot.slot_id,
            "access_mode": slot.access_mode,
            "state": slot.state,
            "web_accessible": slot.web_accessible,
        }

    def detach(self, capability: str) -> dict[str, Any]:
        if not self.live_enabled or self._client is None:
            raise RuntimeError("Live /composable/* bridge is not configured (set SANDBOX_COMPOSABLE_ENDPOINT and SANDBOX_COMPOSABLE_TOKEN)")
        cap = capability.strip()
        if not cap:
            raise ValueError("capability is required")
        ws = self._client.inspect_workspace(self.workspace_id)
        res = self._client.detach_slot(
            self.workspace_id,
            cap,
            expected_generation=ws.generation,
            if_match=ws.etag or ws.generation,
        )
        with self._lock:
            stale = [gid for gid, meta in self._active_grants.items() if meta.get("capability") == cap]
            for gid in stale:
                self._active_grants.pop(gid, None)
                self._grant_versions.pop(gid, None)
        return {"ok": True, "workspace_id": res.workspace_id, "capability": res.capability}

    def issue_grant(self, capability: str, access_mode: str | None = None) -> dict[str, Any]:
        if not self.live_enabled or self._client is None:
            raise RuntimeError("Live /composable/* bridge is not configured (set SANDBOX_COMPOSABLE_ENDPOINT and SANDBOX_COMPOSABLE_TOKEN)")
        cap = capability.strip()
        if not cap:
            raise ValueError("capability is required")
        mode = (access_mode or "").strip() or None
        if mode is not None and mode not in ("view", "control"):
            raise ValueError(f"invalid access_mode {mode!r}; expected 'view' or 'control'")
        with self._lock:
            if self._revoked:
                raise SessionRevokedError("会话已实时吊销（403 SESSION_REVOKED），请先点击「重置会话」")
            lease_version = self._lease_version
            self._inflight_by_version[lease_version] = self._inflight_by_version.get(lease_version, 0) + 1

        try:
            grant = self._client.issue_slot_grant(self.workspace_id, cap, access_mode=mode)
            grant_meta = {
                "grant_id": grant.grant_id,
                "capability": cap,
                "access_mode": grant.access_mode,
                "origin": grant.origin,
                "redeem_url": grant.redeem_url,
                "expires_at": grant.expires_at,
            }

            invalidated = False
            with self._lock:
                if self._revoked or self._lease_version != lease_version:
                    invalidated = True
                else:
                    # Never persist one-time grant_token in polling state snapshots.
                    self._active_grants[grant.grant_id] = grant_meta
                    self._grant_versions[grant.grant_id] = lease_version

            if invalidated:
                # Compensating revocation: lease was revoked/rotated while issuance was in flight.
                compensated = False
                try:
                    res = self._client.revoke_grant(grant.grant_id)
                    compensated = bool(res.revoked)
                except SandboxError as exc:
                    compensated = exc.status == 404
                except Exception:
                    compensated = False
                if not compensated:
                    with self._lock:
                        self._active_grants[grant.grant_id] = grant_meta
                        self._grant_versions[grant.grant_id] = lease_version
                    raise SessionRevokedError(
                        f"会话在签发期间已被吊销，但补偿吊销 Grant {grant.grant_id} 失败，请在能力槽位面板重试吊销"
                    )
                raise SessionRevokedError("会话在签发期间已被实时吊销（403 SESSION_REVOKED），一次性令牌已补偿作废")

            return {
                "ok": True,
                "grant_id": grant.grant_id,
                "grant_token": grant.grant_token,
                "access_mode": grant_meta["access_mode"],
                "origin": grant.origin,
                "redeem_url": grant.redeem_url,
                "expires_at": grant.expires_at,
            }
        finally:
            with self._lock:
                cur = self._inflight_by_version.get(lease_version, 0)
                if cur <= 1:
                    self._inflight_by_version.pop(lease_version, None)
                else:
                    self._inflight_by_version[lease_version] = cur - 1
                self._cond.notify_all()

    def revoke_grant(self, grant_id: str) -> dict[str, Any]:
        if not self.live_enabled or self._client is None:
            raise RuntimeError("Live /composable/* bridge is not configured (set SANDBOX_COMPOSABLE_ENDPOINT and SANDBOX_COMPOSABLE_TOKEN)")
        gid = grant_id.strip()
        if not gid:
            raise ValueError("grant_id is required")
        res = self._client.revoke_grant(gid)
        if not res.revoked:
            raise RuntimeError(f"gateway did not confirm revocation for grant {gid}")
        with self._lock:
            self._active_grants.pop(gid, None)
            self._grant_versions.pop(gid, None)
        return {"ok": True, "grant_id": res.grant_id, "revoked": True}

    def revoke_all_grants(
        self,
        timeout_seconds: float = 5.0,
        *,
        mark_revoked: bool = True,
        max_lease_version: int | None = None,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + max(0.05, float(timeout_seconds))
        with self._lock:
            if mark_revoked:
                self._revoked = True
                self._lease_version += 1
                target_version = self._lease_version
            else:
                target_version = self._lease_version if max_lease_version is None else max_lease_version

            def _has_matching_inflight() -> bool:
                return any(ver <= target_version and cnt > 0 for ver, cnt in self._inflight_by_version.items())

            while _has_matching_inflight():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(timeout=remaining)
            inflight_remaining = _has_matching_inflight()
            grant_ids = [
                gid
                for gid in self._active_grants
                if self._grant_versions.get(gid, 0) <= target_version
            ]

        if not self.live_enabled or self._client is None:
            return {"revoked": [], "failed": [], "partial_failure": False}

        failed: list[dict[str, str]] = []
        if inflight_remaining:
            failed.append(
                {
                    "grant_id": "<in-flight>",
                    "error": f"in-flight grant issuance still draining after {timeout_seconds:.1f}s",
                }
            )
        if not grant_ids:
            return {"revoked": [], "failed": failed, "partial_failure": bool(failed)}

        def _revoke_one(gid: str) -> tuple[str, bool, str]:
            try:
                res = self._client.revoke_grant(gid)
                if res.revoked:
                    return gid, True, ""
                return gid, False, "gateway returned revoked=false"
            except SandboxError as exc:
                if exc.status == 404:
                    return gid, True, ""
                return gid, False, str(exc)
            except Exception as exc:
                return gid, False, str(exc)

        revoked: list[str] = []
        pool = self._revoke_pool
        if pool is None:
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="wb-revoke")
            self._revoke_pool = pool
        future_map = {pool.submit(_revoke_one, gid): gid for gid in grant_ids}
        remaining_wait = max(0.05, deadline - time.monotonic())
        done, not_done = concurrent.futures.wait(future_map.keys(), timeout=remaining_wait)
        for fut in done:
            gid, ok, err_msg = fut.result()
            if ok:
                revoked.append(gid)
            else:
                failed.append({"grant_id": gid, "error": err_msg})
        for fut in not_done:
            gid = future_map[fut]
            fut.cancel()
            failed.append({"grant_id": gid, "error": f"revoke timed out after {timeout_seconds:.1f}s"})

        with self._lock:
            for gid in revoked:
                if self._grant_versions.get(gid, 0) <= target_version:
                    self._active_grants.pop(gid, None)
                    self._grant_versions.pop(gid, None)
        return {
            "revoked": sorted(revoked),
            "failed": sorted(failed, key=lambda item: item["grant_id"]),
            "partial_failure": bool(failed),
        }


class WorkbenchController:
    """Coordinates Coding, 30fps Desktop/Chrome, PTY, Files, and Governance."""

    def __init__(
        self,
        runtime_endpoint: str,
        coding_instance_id: str,
        workbench_container: str,
        cdp_url: str,
        vnc_embed_url: str,
        pty_ws_url: str,
        shared_volume: str,
        composable_endpoint: str | None = None,
        composable_token: str | None = None,
        composable_workspace_id: str = "ws-workbench",
    ) -> None:
        self.runtime_endpoint = runtime_endpoint
        self.coding_instance_id = coding_instance_id
        self.workbench_container = workbench_container
        self.vnc_embed_url = vnc_embed_url
        self.pty_ws_url = pty_ws_url
        self._pty_base_url = pty_ws_url.split("?", 1)[0].rstrip("/")
        self.shared_volume = shared_volume

        self.client = SandboxClient(endpoint=runtime_endpoint, timeout=30.0)
        self.coding_session = SandboxSession(coding_instance_id, self.client)
        self.workbench_token = secrets.token_hex(24)
        self.composable = ComposableBridge(
            shared_volume=shared_volume,
            coding_instance_id=coding_instance_id,
            composable_endpoint=composable_endpoint,
            api_token=composable_token,
            workspace_id=composable_workspace_id,
        )
        self.cdp = CDPSession(cdp_url, width=1280, height=720)
        self.cdp.connect(deadline=30.0)

        self._lock = threading.RLock()
        self.control_mode = "AGENT"  # AGENT | HUMAN | REVOKED
        self.control_banner = "实时 30fps 云桌面与图形 Chrome 已就绪 — 可直接点击操控，或一键触发左侧完整任务"
        self.lease_id = f"lease-{int(time.time())}"
        self.inspect_tier = "browser.inspect.readonly"  # Tier 1 default | Tier 2: browser.devtools.full
        self.interactive_gate = True

        self.active_mission_id: str | None = None
        self.mission_status = "idle"  # idle | running | done | failed | revoked | cancelled
        self.mission_error = ""
        self.mission_steps: list[dict[str, Any]] = []
        self._cancel_event: threading.Event | None = None
        self._worker_thread: threading.Thread | None = None
        self._asset_cache: dict[str, bytes] = {}
        self.audit_log: list[dict[str, str]] = []

        self._runner = MissionRunner(self)
        self.audit(
            "session.ready",
            f"Coding={coding_instance_id}, Browser={self.cdp.browser_version}, VNC=30fps RFB, PTY=WebSocket",
        )

    def get_xterm_asset(self, url_path: str) -> tuple[bytes, str] | None:
        entry = XTERM_ASSETS.get(url_path)
        if entry is None:
            return None
        container_path, mime = entry
        if url_path not in self._asset_cache:
            proc = subprocess.run(
                ["docker", "exec", self.workbench_container, "cat", container_path],
                capture_output=True,
                timeout=10,
            )
            if proc.returncode != 0:
                raise FileNotFoundError(container_path)
            self._asset_cache[url_path] = proc.stdout
        return self._asset_cache[url_path], mime

    def audit(self, event: str, message: str) -> None:
        with self._lock:
            self.audit_log.insert(
                0,
                {
                    "ts": time.strftime("%H:%M:%S"),
                    "event": event,
                    "mode": self.control_mode,
                    "lease": self.lease_id,
                    "message": message,
                },
            )
            if len(self.audit_log) > 80:
                self.audit_log = self.audit_log[:80]

    def _sync_pty_token(self, new_token: str | None) -> None:
        container = getattr(self, "workbench_container", "")
        if not container:
            return
        try:
            if new_token is None:
                subprocess.run(
                    [
                        "docker",
                        "exec",
                        container,
                        "bash",
                        "-lc",
                        "rm -f /tmp/pty-token && pkill -USR1 -f '[p]ty_server.py' || true",
                    ],
                    capture_output=True,
                    timeout=5,
                )
            else:
                subprocess.run(
                    [
                        "docker",
                        "exec",
                        "-i",
                        container,
                        "bash",
                        "-lc",
                        "umask 077 && cat > /tmp/pty-token.tmp && mv -f /tmp/pty-token.tmp /tmp/pty-token && pkill -USR1 -f '[p]ty_server.py' || true",
                    ],
                    input=new_token.encode("ascii"),
                    capture_output=True,
                    timeout=5,
                )
        except Exception:
            pass

    def _clear_sandbox_clipboard(self) -> None:
        """Clear X11 CLIPBOARD and PRIMARY buffers on role handoff or revocation."""
        container = getattr(self, "workbench_container", "")
        if not container:
            return
        try:
            subprocess.run(
                [
                    "docker",
                    "exec",
                    container,
                    "bash",
                    "-lc",
                    "DISPLAY=:99 bash -c '"
                    "if command -v xsel >/dev/null 2>&1; then xsel -bc; xsel -pc; "
                    "elif command -v xclip >/dev/null 2>&1; then printf \"\" | xclip -selection clipboard; printf \"\" | xclip -selection primary; fi"
                    "' || true",
                ],
                capture_output=True,
                timeout=3,
            )
        except Exception:
            pass

    def set_control_mode(self, mode: str, reason: str = "") -> dict[str, Any]:
        revoked_version: int | None = None
        mode_changed = False
        with self._lock:
            if self.control_mode == "REVOKED" and mode in ("HUMAN", "AGENT"):
                raise SessionRevokedError("会话已吊销（403 SESSION_REVOKED），请先点击「重置会话」签发新租约")
            mode_changed = self.control_mode != mode
            self.control_mode = mode
            if mode == "HUMAN":
                self.control_banner = reason or "人工接管模式：Agent 已暂停，请直接在 30fps 桌面 / Chrome 中操作"
            elif mode == "AGENT":
                self.control_banner = reason or "控制权已交还 Agent — 自动化步骤继续执行"
            elif mode == "REVOKED":
                if self._cancel_event is not None:
                    self._cancel_event.set()
                self.control_banner = reason or "会话租约已实时吊销（403 SESSION_REVOKED）— 桌面已锁定只读，Agent 动作立即阻断"
                # Update Bridge revoked state atomically under self._lock and capture the
                # exact lease version so stale revocations never touch grants from a newer lease.
                revoked_version = self.composable.mark_revoked()
        if mode_changed or mode == "REVOKED":
            self._clear_sandbox_clipboard()
        grant_report = {"revoked": [], "failed": [], "partial_failure": False}
        if mode == "REVOKED":
            self._sync_pty_token(None)
            grant_report = self.composable.revoke_all_grants(
                mark_revoked=False,
                max_lease_version=revoked_version,
            )
            if grant_report["revoked"]:
                self.audit(
                    "composable.grants_revoked",
                    f"Revoked live Web Gateway grants: {', '.join(grant_report['revoked'])}",
                )
            if grant_report["failed"]:
                failed_ids = ", ".join(item["grant_id"] for item in grant_report["failed"])
                self.audit(
                    "composable.grants_revoke_failed",
                    f"Partial failure revoking grants ({failed_ids}) — retry required",
                )
        self.audit(f"control.{mode.lower()}", self.control_banner)
        return grant_report

    def reset_session(self) -> None:
        new_pty_token = secrets.token_hex(24)
        self._clear_sandbox_clipboard()
        self._sync_pty_token(new_pty_token)
        with self._lock:
            self.lease_id = f"lease-{int(time.time())}-{secrets.token_hex(3)}"
            base = getattr(self, "_pty_base_url", "")
            if base:
                self.pty_ws_url = f"{base}/?token={new_pty_token}"
            self.control_mode = "AGENT"
            self.control_banner = f"已签发新租约 {self.lease_id} — 30fps 云桌面与 Agent 恢复就绪"
            if self.mission_status in ("revoked", "cancelled", "failed"):
                self.mission_status = "idle"
                self.mission_error = ""
            self.composable.reset_lease()
        self.audit("session.reset", f"Issued fresh session lease {self.lease_id}")

    # ------------------------------------------------------------------
    # Real container execution helpers
    # ------------------------------------------------------------------
    def exec_coding(self, command: str) -> str:
        self._ensure_not_revoked("coding.exec")
        return self.coding_session.execute_command(command)

    def exec_workbench(self, bash_cmd: str, timeout: int = 30) -> str:
        proc = subprocess.run(
            ["docker", "exec", self.workbench_container, "bash", "-lc", bash_cmd],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0:
            raise RuntimeError(f"workbench exec failed (rc={proc.returncode}): {out.strip()}")
        return out

    def write_shared_bytes(self, rel_path: str, data: bytes) -> None:
        rel_clean = rel_path.lstrip("/")
        if not rel_clean or "\x00" in rel_clean or ".." in Path(rel_clean).parts:
            raise ValueError("path traversal blocked")
        target = f"/mnt/user-data/{rel_clean}"
        parent = os.path.dirname(target)
        proc = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                self.workbench_container,
                "bash",
                "-lc",
                f"mkdir -p {shlex.quote(parent)} && cat > {shlex.quote(target)}",
            ],
            input=data,
            capture_output=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.decode("utf-8", errors="replace"))

    # ------------------------------------------------------------------
    # Desktop App & Live GUI Chrome quick controls
    # ------------------------------------------------------------------
    def launch_desktop_app(self, app: str) -> dict[str, Any]:
        if self.control_mode == "REVOKED":
            raise SessionRevokedError("Session is revoked; click Reset first")
        if app == "chromium":
            self.exec_workbench(
                "DISPLAY=:99 bash -c 'WIN=$(xdotool search --onlyvisible --class chromium | head -n 1); "
                "if [ -n \"$WIN\" ]; then xdotool windowactivate \"$WIN\"; "
                "else nohup chromium --user-data-dir=/tmp/chrome-profile --no-first-run --no-default-browser-check "
                "--disable-gpu --disable-software-rasterizer --disable-dev-shm-usage --remote-debugging-port=9223 "
                "--remote-allow-origins=* --start-maximized http://127.0.0.1:18090/portal >/tmp/chromium.log 2>&1 & fi'"
            )
        elif app == "terminal":
            self.exec_workbench(
                "DISPLAY=:99 nohup xfce4-terminal --title='Sandbox Terminal' --working-directory=/mnt/user-data/workspace >/tmp/xfceterm_u.log 2>&1 &"
            )
        elif app == "files":
            self.exec_workbench("DISPLAY=:99 nohup thunar /mnt/user-data >/tmp/thunar_u.log 2>&1 &")
        elif app == "editor":
            self.exec_workbench(
                "DISPLAY=:99 bash -c 'F=/mnt/user-data/workspace/analyze.py; [ -f \"$F\" ] || F=/mnt/user-data/workspace/hello_sandbox.py; "
                "touch \"$F\"; nohup mousepad \"$F\" >/tmp/mousepad_u.log 2>&1 &'"
            )
        else:
            raise ValueError(f"Unknown app: {app}")
        self.audit("desktop.launch", f"Focused/launched '{app}' on live XFCE4 desktop")
        return {"ok": True}

    def ensure_chromium_ready(self, timeout: float = 15.0) -> None:
        """Ensure Chromium GUI is running and CDP is connected (auto-launches if closed)."""
        self._ensure_not_revoked("browser.ensure")
        if not self.cdp.get_local_devtools_url():
            self.launch_desktop_app("chromium")
            end = time.time() + timeout
            while time.time() < end:
                if self.cdp.get_local_devtools_url():
                    break
                time.sleep(0.3)
            self.cdp.connect(deadline=10.0)
        else:
            self.launch_desktop_app("chromium")

    def browser_navigate(self, url: str) -> dict[str, Any]:
        self._ensure_not_revoked("browser.navigate")
        self.ensure_chromium_ready()
        self.cdp.navigate(url)
        self.audit("browser.navigate", f"Live GUI Chromium navigated to {self.cdp.current_url}")
        return {"ok": True, "url": self.cdp.current_url, "title": self.cdp.current_title}

    # ------------------------------------------------------------------
    # Tiered Browser Inspection (Elements / Console / Sources / Network) + Native F12
    # ------------------------------------------------------------------
    def _ensure_not_revoked(self, action: str) -> None:
        if self.control_mode == "REVOKED":
            self.audit("fencing.blocked", f"Blocked {action}: 403 SESSION_REVOKED")
            raise SessionRevokedError("会话已实时吊销（403 SESSION_REVOKED），请先点击「重置会话」")

    def set_inspect_tier(self, tier: str) -> dict[str, Any]:
        self._ensure_not_revoked("inspect.tier")
        if tier not in ("browser.inspect.readonly", "browser.devtools.full"):
            raise ValueError(f"Unsupported inspection tier: {tier}")
        with self._lock:
            self.inspect_tier = tier
        self.audit("inspect.tier", f"Inspection tier set to {tier}")
        return {"ok": True, "inspect_tier": tier}

    def toggle_native_devtools(self) -> dict[str, Any]:
        self._ensure_not_revoked("desktop.devtools")
        with self._lock:
            if self.inspect_tier != "browser.devtools.full":
                self.inspect_tier = "browser.devtools.full"
        self.launch_desktop_app("chromium")
        self.exec_workbench(
            "DISPLAY=:99 bash -c 'WIN=$(xdotool search --onlyvisible --class chromium | head -n 1); "
            "if [ -n \"$WIN\" ]; then xdotool windowactivate --sync \"$WIN\" && sleep 0.15 && xdotool key --window \"$WIN\" F12; fi'"
        )
        self.audit("devtools.f12", "Toggled native Chrome DevTools (Tier 2: browser.devtools.full)")
        return {"ok": True, "inspect_tier": self.inspect_tier}

    def inspect_summary(self) -> dict[str, Any]:
        self._ensure_not_revoked("inspect.summary")
        data = self.cdp.inspect_summary()
        data["inspect_tier"] = self.inspect_tier
        return data

    def inspect_dom(self, selector: str = "") -> dict[str, Any]:
        self._ensure_not_revoked("inspect.dom")
        data = self.cdp.inspect_dom(selector)
        data["inspect_tier"] = self.inspect_tier
        return data

    def inspect_source(self, script_id: str) -> dict[str, Any]:
        self._ensure_not_revoked("inspect.source")
        data = self.cdp.get_script_source(script_id)
        data["inspect_tier"] = self.inspect_tier
        return data

    def clear_inspect(self) -> dict[str, Any]:
        self._ensure_not_revoked("inspect.clear")
        self.cdp.clear_inspect()
        return {"ok": True}

    # ------------------------------------------------------------------
    # Shared /mnt/user-data File Explorer
    # ------------------------------------------------------------------
    def list_files(self) -> list[dict[str, Any]]:
        script = r"""python3 - <<'PY'
import json, os
root = "/mnt/user-data"
items = []
for sub in ("outputs", "workspace", "uploads"):
    base = os.path.join(root, sub)
    if not os.path.isdir(base):
        continue
    for dirpath, _, filenames in os.walk(base):
        if "__pycache__" in dirpath:
            continue
        for name in sorted(filenames):
            if name.endswith(".pyc"):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            st = os.stat(full)
            items.append({
                "path": rel,
                "folder": sub,
                "name": name,
                "size": st.st_size,
                "mtime": int(st.st_mtime),
            })
items.sort(key=lambda x: (0 if x["folder"] == "outputs" else 1, -x["mtime"], x["path"]))
print(json.dumps(items, ensure_ascii=False))
PY"""
        out = self.exec_workbench(script)
        return json.loads(out)

    def read_file_bytes(self, rel_path: str) -> tuple[bytes, str]:
        self._ensure_not_revoked("files.raw")
        clean = rel_path.lstrip("/")
        if not clean or "\x00" in clean or ".." in Path(clean).parts:
            raise ValueError("invalid file path")
        py_reader = (
            "import os, sys; "
            "root = os.path.realpath('/mnt/user-data'); "
            "target = os.path.realpath(os.path.join(root, sys.argv[1])); "
            "sys.exit(2) if not (target == root or target.startswith(root + os.sep)) else None; "
            "sys.exit(3) if not os.path.isfile(target) else None; "
            "sys.stdout.buffer.write(open(target, 'rb').read())"
        )
        proc = subprocess.run(
            ["docker", "exec", self.workbench_container, "python3", "-c", py_reader, clean],
            capture_output=True,
            timeout=10,
        )
        if proc.returncode == 2:
            raise ValueError("invalid file path")
        if proc.returncode != 0:
            raise FileNotFoundError(clean)
        mime, _ = mimetypes.guess_type(clean)
        return proc.stdout, mime or "application/octet-stream"

    # ------------------------------------------------------------------
    # Mission orchestration (with instant cancel & seamless switching!)
    # ------------------------------------------------------------------
    def stop_mission(self) -> dict[str, Any]:
        old_thread: threading.Thread | None = None
        with self._lock:
            if self._cancel_event is not None:
                self._cancel_event.set()
            old_thread = self._worker_thread
            if self.control_mode == "HUMAN":
                self.control_mode = "AGENT"
        if old_thread is not None and old_thread.is_alive():
            old_thread.join(timeout=3.0)
        with self._lock:
            if self.mission_status == "running":
                self.mission_status = "cancelled"
            if self.control_mode != "REVOKED":
                self.control_banner = "当前任务已中止 — 你可以直接操控桌面或随时启动其他任务"
        self.audit("mission.stop", "Operator stopped active mission")
        return {"ok": True}

    def start_mission(
        self,
        mission_id: str,
        interactive_gate: bool = True,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if self.control_mode == "REVOKED":
                self.audit("fencing.blocked", f"Rejected start_mission({mission_id}): 403 SESSION_REVOKED")
                raise SessionRevokedError("会话已被实时吊销（403 SESSION_REVOKED），请先点击右上角「重置会话」")

            start_lease_id = self.lease_id
            # Seamlessly cancel any previously running or paused mission!
            prev_cancel = self._cancel_event
            prev_thread = self._worker_thread
            if prev_cancel is not None:
                prev_cancel.set()

        if prev_thread is not None and prev_thread.is_alive():
            prev_thread.join(timeout=3.0)

        cancel_ev = threading.Event()
        with self._lock:
            if self.control_mode == "REVOKED" or self.lease_id != start_lease_id:
                self.audit("fencing.blocked", f"Rejected start_mission({mission_id}) after drain: 403 SESSION_REVOKED")
                raise SessionRevokedError("会话在任务切换期间已被吊销或重置（403 SESSION_REVOKED），请先确认会话状态")
            self._cancel_event = cancel_ev
            self.active_mission_id = mission_id
            self.mission_status = "running"
            self.mission_error = ""
            self.mission_steps = []
            self.interactive_gate = interactive_gate
            self.control_mode = "AGENT"
            self.control_banner = f"Agent 正在实时 30fps 云桌面中执行任务 — 随时可点击「接管控制」「中止」或切换其他任务"

        self.audit("mission.start", f"Started real end-to-end mission '{mission_id}'")

        def _worker() -> None:
            try:
                self._runner.run(mission_id, self.mission_steps, cancel_ev, params=params)
                with self._lock:
                    if self._cancel_event is cancel_ev:
                        self.mission_status = "done"
                        self.control_banner = "任务全部完成！现在可以直接在右侧 30fps 云桌面 / Chrome / PTY 终端中自由体验"
                self.audit("mission.done", f"Mission '{mission_id}' completed")
            except MissionCancelledError:
                with self._lock:
                    if self._cancel_event is cancel_ev:
                        self.mission_status = "cancelled"
            except SessionRevokedError as err:
                with self._lock:
                    if self._cancel_event is cancel_ev:
                        self.mission_status = "revoked"
                        self.mission_error = str(err)
            except Exception as err:
                with self._lock:
                    if self._cancel_event is cancel_ev:
                        self.mission_status = "failed"
                        self.mission_error = str(err)
                self.audit("mission.failed", f"Mission '{mission_id}' failed: {err}")

        t = threading.Thread(target=_worker, daemon=True)
        with self._lock:
            self._worker_thread = t
        t.start()
        return {"ok": True, "mission_id": mission_id}

    def state_snapshot(self) -> dict[str, Any]:
        with self._lock:
            is_revoked = self.control_mode == "REVOKED"
            snap = {
                "runtime_endpoint": self.runtime_endpoint,
                "coding_instance_id": self.coding_instance_id,
                "workbench_container": self.workbench_container,
                "shared_volume": self.shared_volume,
                "vnc_embed_url": self.vnc_embed_url,
                "pty_ws_url": "" if is_revoked else self.pty_ws_url,
                "devtools_embed_url": "",
                "browser_version": self.cdp.browser_version,
                "browser_url": self.cdp.current_url,
                "control_mode": self.control_mode,
                "control_banner": self.control_banner,
                "lease_id": self.lease_id,
                "inspect_tier": self.inspect_tier,
                "inspect_counts": self.cdp.inspect_summary()["counts"],
                "missions": MISSIONS_META,
                "active_mission_id": self.active_mission_id,
                "mission_status": self.mission_status,
                "mission_error": self.mission_error,
                "mission_steps": list(self.mission_steps),
                "audit_log": list(self.audit_log[:30]),
                "composable_mode": "composable-live" if self.composable.live_enabled else "workbench-local",
            }
        if not is_revoked:
            snap["devtools_embed_url"] = self.cdp.get_local_devtools_url()
        return snap

    def slots_snapshot(self) -> dict[str, Any]:
        return self.composable.snapshot()

    def attach_slot(self, capability: str, access_mode: str | None = None) -> dict[str, Any]:
        self._ensure_not_revoked("composable.attach")
        res = self.composable.attach(capability, access_mode=access_mode)
        self.audit("composable.attach", f"Attached capability slot '{capability}' ({res.get('access_mode') or 'default'}) on {res.get('workspace_id')}")
        return res

    def detach_slot(self, capability: str) -> dict[str, Any]:
        self._ensure_not_revoked("composable.detach")
        res = self.composable.detach(capability)
        self.audit("composable.detach", f"Detached capability slot '{capability}' on {res.get('workspace_id')}")
        return res

    def issue_slot_grant(self, capability: str, access_mode: str | None = None) -> dict[str, Any]:
        self._ensure_not_revoked("composable.grant.issue")
        res = self.composable.issue_grant(capability, access_mode=access_mode)
        self.audit("composable.grant.issue", f"Issued one-time {res.get('access_mode') or 'unknown'} grant {res['grant_id']} for '{capability}' ({res['origin']})")
        return res

    def revoke_slot_grant(self, grant_id: str) -> dict[str, Any]:
        res = self.composable.revoke_grant(grant_id)
        self.audit("composable.grant.revoke", f"Revoked grant {res['grant_id']} (active WS/HTTP streams terminated)")
        return res


def make_handler(ctrl: WorkbenchController):
    index_path = WORKBENCH_DIR / "index.html"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("invalid Content-Length header") from exc
            if length < 0 or length > (1 << 20):
                raise ValueError("request body size out of bounds (max 1 MiB)")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                parsed = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("invalid JSON request body") from exc
            if not isinstance(parsed, dict):
                raise ValueError("JSON request body must be an object")
            return parsed

        def _allowed_hosts(self) -> set[str]:
            port = self.server.server_address[1]
            hosts = {
                f"127.0.0.1:{port}",
                f"localhost:{port}",
                f"[::1]:{port}",
            }
            if port == 80:
                hosts.update({"127.0.0.1", "localhost", "[::1]"})
            return hosts

        def _require_valid_host(self) -> str | None:
            raw_hosts = self.headers.get_all("Host") or []
            if len(raw_hosts) != 1:
                self._send_json(403, {"ok": False, "code": "FORBIDDEN_HOST", "error": "missing or duplicate Host header"})
                return None
            host = raw_hosts[0].strip().lower()
            if host not in self._allowed_hosts():
                self._send_json(403, {"ok": False, "code": "FORBIDDEN_HOST", "error": "Host header not in loopback allowlist"})
                return None
            return host

        def do_GET(self) -> None:
            if self._require_valid_host() is None:
                return
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                if path in ("/", "/index.html"):
                    html_text = index_path.read_text(encoding="utf-8")
                    meta_tag = f'<meta name="wb-token" content="{ctrl.workbench_token}" />'
                    if "</head>" in html_text:
                        html_text = html_text.replace("</head>", f"  {meta_tag}\n</head>", 1)
                    data = html_text.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                if path == "/logo.png":
                    logo_path = WORKBENCH_DIR / "logo.png"
                    if not logo_path.is_file():
                        self.send_error(404)
                        return
                    data = logo_path.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                if path in XTERM_ASSETS:
                    asset = ctrl.get_xterm_asset(path)
                    if asset is None:
                        self.send_error(404)
                        return
                    data, mime = asset
                    self.send_response(200)
                    self.send_header("Content-Type", mime)
                    self.send_header("Cache-Control", "public, max-age=3600")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                if path == "/api/state":
                    self._send_json(200, ctrl.state_snapshot())
                    return

                if path == "/api/slots":
                    self._send_json(200, ctrl.slots_snapshot())
                    return

                if path == "/api/inspect/summary":
                    self._send_json(200, ctrl.inspect_summary())
                    return

                if path == "/api/inspect/dom":
                    qs = parse_qs(parsed.query)
                    sel = (qs.get("selector") or [""])[0]
                    self._send_json(200, ctrl.inspect_dom(sel))
                    return

                if path == "/api/inspect/source":
                    qs = parse_qs(parsed.query)
                    sid = (qs.get("script_id") or [""])[0]
                    if not sid:
                        self._send_json(400, {"ok": False, "error": "script_id required"})
                        return
                    self._send_json(200, ctrl.inspect_source(sid))
                    return

                if path == "/api/files":
                    self._send_json(200, {"files": ctrl.list_files()})
                    return

                if path == "/api/files/raw":
                    ctrl._ensure_not_revoked("files.raw")
                    qs = parse_qs(parsed.query)
                    rel = (qs.get("path") or [""])[0]
                    data, mime = ctrl.read_file_bytes(rel)
                    self.send_response(200)
                    self.send_header("Content-Type", mime)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    # Isolate untrusted workspace HTML artifacts into an opaque sandboxed origin
                    # so scripts in previewed files can never access Workbench same-origin APIs.
                    self.send_header("Content-Security-Policy", "sandbox allow-scripts")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                self.send_error(404, "Not found")
            except SessionRevokedError as err:
                self._send_json(403, {"ok": False, "code": "SESSION_REVOKED", "error": str(err)})
            except Exception as err:
                self._send_json(500, {"ok": False, "error": str(err)})

        def _require_workbench_auth(self) -> bool:
            host = self._require_valid_host()
            if host is None:
                return False
            token = self.headers.get("X-Workbench-Token", "")
            fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            origin = (self.headers.get("Origin") or "").strip()
            raw_ct = (self.headers.get("Content-Type") or "").strip()
            media_type = raw_ct.split(";", 1)[0].strip().lower()

            if fetch_site == "cross-site":
                self._send_json(403, {"ok": False, "code": "FORBIDDEN_ORIGIN", "error": "cross-site request blocked"})
                return False
            if origin:
                allowed_origins = {f"http://{host}", f"https://{host}"}
                if origin.lower() not in allowed_origins:
                    self._send_json(403, {"ok": False, "code": "FORBIDDEN_ORIGIN", "error": "origin does not match workbench host"})
                    return False
            if media_type != "application/json":
                self._send_json(415, {"ok": False, "code": "UNSUPPORTED_MEDIA_TYPE", "error": "Content-Type must be application/json"})
                return False
            if not secrets.compare_digest(token, ctrl.workbench_token):
                self._send_json(403, {"ok": False, "code": "FORBIDDEN_CSRF", "error": "missing or invalid X-Workbench-Token"})
                return False
            return True

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                if not self._require_workbench_auth():
                    return
                body = self._read_json()

                if path == "/api/mission/start":
                    mid = str(body.get("mission_id", ""))
                    gate = bool(body.get("interactive_gate", True))
                    params = body.get("params") if isinstance(body.get("params"), dict) else {}
                    self._send_json(200, ctrl.start_mission(mid, interactive_gate=gate, params=params))
                    return

                if path == "/api/mission/stop":
                    self._send_json(200, ctrl.stop_mission())
                    return

                if path == "/api/control/takeover":
                    ctrl.set_control_mode("HUMAN")
                    self._send_json(200, {"ok": True, "mode": ctrl.control_mode})
                    return

                if path == "/api/control/handback":
                    ctrl.set_control_mode("AGENT")
                    self._send_json(200, {"ok": True, "mode": ctrl.control_mode})
                    return

                if path == "/api/control/revoke":
                    report = ctrl.set_control_mode("REVOKED")
                    self._send_json(
                        200,
                        {
                            "ok": not report["partial_failure"],
                            "mode": ctrl.control_mode,
                            "grants_revoked": report["revoked"],
                            "grants_failed": report["failed"],
                            "partial_failure": report["partial_failure"],
                        },
                    )
                    return

                if path == "/api/control/reset":
                    ctrl.reset_session()
                    self._send_json(200, {"ok": True, "mode": ctrl.control_mode, "lease_id": ctrl.lease_id})
                    return

                if path == "/api/desktop/launch":
                    self._send_json(200, ctrl.launch_desktop_app(str(body.get("app", "chromium"))))
                    return

                if path == "/api/desktop/devtools":
                    self._send_json(200, ctrl.toggle_native_devtools())
                    return

                if path == "/api/inspect/clear":
                    self._send_json(200, ctrl.clear_inspect())
                    return

                if path == "/api/inspect/tier":
                    self._send_json(200, ctrl.set_inspect_tier(str(body.get("tier", "browser.inspect.readonly"))))
                    return

                if path == "/api/browser/navigate":
                    self._send_json(200, ctrl.browser_navigate(str(body.get("url", ""))))
                    return

                if path == "/api/coding/exec":
                    ctrl._ensure_not_revoked("coding.exec")
                    cmd = str(body.get("command", "")).strip()
                    if not cmd:
                        self._send_json(400, {"ok": False, "error": "empty command"})
                        return
                    t0 = time.time()
                    out = ctrl.exec_coding(cmd)
                    ms = int((time.time() - t0) * 1000)
                    ctrl.audit("coding.exec", f"[ro-rootfs] $ {cmd} ({ms}ms)")
                    self._send_json(200, {"ok": True, "output": out, "duration_ms": ms})
                    return

                if path == "/api/slots/attach":
                    raw_mode = body.get("access_mode")
                    self._send_json(200, ctrl.attach_slot(str(body.get("capability", "")), str(raw_mode) if raw_mode is not None else None))
                    return

                if path == "/api/slots/detach":
                    self._send_json(200, ctrl.detach_slot(str(body.get("capability", ""))))
                    return

                if path == "/api/slots/grant":
                    raw_mode = body.get("access_mode")
                    self._send_json(200, ctrl.issue_slot_grant(str(body.get("capability", "")), str(raw_mode) if raw_mode is not None else None))
                    return

                if path == "/api/slots/grant/revoke":
                    self._send_json(200, ctrl.revoke_slot_grant(str(body.get("grant_id", ""))))
                    return

                self.send_error(404, "Not found")
            except SessionRevokedError as err:
                self._send_json(403, {"ok": False, "code": "SESSION_REVOKED", "error": str(err)})
            except SandboxError as err:
                self._send_json(err.status, {"ok": False, "code": err.code or "SANDBOX_ERROR", "error": str(err)})
            except ValueError as err:
                self._send_json(400, {"ok": False, "error": str(err)})
            except Exception as err:
                self._send_json(500, {"ok": False, "error": str(err)})

    return Handler


def main() -> None:
    port = int(os.environ.get("WORKBENCH_PORT", "18888"))
    ctrl = WorkbenchController(
        runtime_endpoint=os.environ["SANDBOX_ENDPOINT"],
        coding_instance_id=os.environ["CODING_INSTANCE_ID"],
        workbench_container=os.environ["WORKBENCH_CONTAINER"],
        cdp_url=os.environ["BROWSER_CDP_URL"],
        vnc_embed_url=os.environ["VNC_EMBED_URL"],
        pty_ws_url=os.environ["PTY_WS_URL"],
        shared_volume=os.environ["SHARED_VOLUME"],
        composable_endpoint=os.environ.get("SANDBOX_COMPOSABLE_ENDPOINT"),
        composable_token=os.environ.get("SANDBOX_COMPOSABLE_TOKEN"),
        composable_workspace_id=os.environ.get("SANDBOX_COMPOSABLE_WORKSPACE_ID", "ws-workbench"),
    )
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctrl))
    print(f"WORKBENCH_READY http://127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ctrl.composable.close()
        ctrl.cdp.close()


if __name__ == "__main__":
    main()
