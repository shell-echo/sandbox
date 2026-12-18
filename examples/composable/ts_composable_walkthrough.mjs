#!/usr/bin/env node
/**
 * End-to-end /composable/* plug-and-play walkthrough using the zero-dependency TypeScript/Node SDK.
 *
 * Demonstrates:
 *   1. Capability discovery (listCapabilities)
 *   2. Lean Workspace creation with the `coding` baseline
 *   3. Auto-routed command execution inside the Workspace (execInWorkspace)
 *   4. Workspace-level stateful Python code interpreter (variables survive across cells)
 *   5. Idempotent capability plug-in ensure (ensureCapability — attach + reuse)
 *   6. One-call `autoAttach` browser Grant issuance + immediate revocation
 *   7. Workspace checkpoint snapshot (create -> restore -> delete, skipped cleanly if disabled)
 *   8. Clean slot detach + Workspace destruction + 409 Conflict stale generation demo
 *
 * Usage:
 *   # Self-contained mock walkthrough:
 *   node examples/composable/ts_composable_walkthrough.mjs --mock
 *
 *   # Against native Linux `sandbox serve` with [composable] enabled:
 *   SANDBOX_URL=http://127.0.0.1:8080 SANDBOX_TOKEN=<bearer> \
 *     node examples/composable/ts_composable_walkthrough.mjs --capability jupyter
 */

import { SandboxClient, SandboxError } from "../../sdk/typescript/dist/index.js";

function parseArgs(argv) {
  const args = {
    mock: false,
    endpoint: process.env.SANDBOX_URL || "http://127.0.0.1:8080",
    token: process.env.SANDBOX_TOKEN || "",
    workspaceId: process.env.WORKSPACE_ID || "ws-ts-composable",
    capability: process.env.CAPABILITY || "vscode",
  };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--mock") args.mock = true;
    else if (argv[i] === "--endpoint" && argv[i + 1]) args.endpoint = argv[++i];
    else if (argv[i] === "--token" && argv[i + 1]) args.token = argv[++i];
    else if (argv[i] === "--workspace-id" && argv[i + 1]) args.workspaceId = argv[++i];
    else if (argv[i] === "--capability" && argv[i + 1]) args.capability = argv[++i];
  }
  return args;
}

function makeMockComposableFetch(expectedToken) {
  let genSeq = 0;
  let ctxSeq = 0;
  let snapSeq = 0;
  const workspaces = new Map();
  const codeContexts = new Map();
  const snapshots = new Map();

  const ensureSlot = (ws, cap) => {
    const existing = ws.slots.find((s) => s.capability === cap);
    if (existing) {
      return { slot: existing, reused: true };
    }
    const slot = {
      capability: cap,
      slot_id: `${ws.id}-${cap}-${ws.generation}`,
      state: "ready",
      web_accessible: cap === "vscode" || cap === "jupyter",
      access_mode: cap === "vscode" || cap === "jupyter" ? "control" : "",
      created_at: new Date().toISOString(),
    };
    ws.slots.push(slot);
    return { slot, reused: false };
  };

  return async (url, init = {}) => {
    const u = new URL(url);
    const method = init.method || "GET";
    const headers = init.headers || {};
    const body = init.body ? JSON.parse(init.body) : {};
    const json = (status, payload, extra = {}) =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { "Content-Type": "application/json", ...extra },
      });

    if (headers.Authorization !== `Bearer ${expectedToken}`) {
      return json(401, { success: false, code: "unauthorized" });
    }
    if (method === "GET" && u.pathname === "/composable/capabilities") {
      return json(200, {
        success: true,
        data: [
          { id: "coding", adapter: "exec", workspace_mount_mode: "rw", web_accessible: false },
          { id: "vscode", adapter: "web-vscode", workspace_mount_mode: "rw", web_accessible: true },
          { id: "jupyter", adapter: "web-jupyter", workspace_mount_mode: "rw", web_accessible: true },
        ],
      });
    }
    if (method === "POST" && u.pathname === "/composable/workspaces") {
      genSeq += 1;
      const ws = {
        id: body.id,
        generation: genSeq,
        state: "ready",
        slots: body.capabilities.map((cap) => ({
          capability: cap,
          slot_id: `${body.id}-${cap}-${genSeq}`,
          state: "ready",
          web_accessible: cap === "vscode" || cap === "jupyter",
          access_mode: cap === "vscode" || cap === "jupyter" ? "control" : "",
          created_at: new Date().toISOString(),
        })),
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      workspaces.set(ws.id, ws);
      return json(200, { success: true, data: ws }, { ETag: `"${genSeq}"` });
    }

    const checkGen = (ws, bodyGen) => {
      const rawIfMatch = headers["If-Match"];
      const qGen = u.searchParams.get("expected_generation");
      const expected =
        bodyGen ?? (rawIfMatch ? Number(String(rawIfMatch).replaceAll('"', "")) : undefined) ?? (qGen ? Number(qGen) : undefined);
      if (expected !== undefined && expected !== ws.generation) {
        return json(409, { success: false, code: "instance_workspace_busy", message: "stale generation" });
      }
      return null;
    };

    const parts = u.pathname.split("/").filter(Boolean).map(decodeURIComponent);

    if (method === "POST" && parts.length === 4 && parts[3] === "exec") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, body.expected_generation);
      if (conflict) return conflict;
      const cap = body.capability || "coding";
      const { slot, reused } = ensureSlot(ws, cap);
      return json(
        200,
        {
          success: true,
          data: {
            workspace_id: ws.id,
            workspace_generation: ws.generation,
            capability: cap,
            provided_by: slot.capability,
            slot_id: slot.slot_id,
            auto_attached: !reused,
            result: { stdout: `ok: ${body.command || ""}\n`, stderr: "", exit_code: 0 },
          },
        },
        { ETag: `"${ws.generation}"` }
      );
    }

    if (method === "POST" && parts.length === 5 && parts[3] === "code" && parts[4] === "contexts") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, body.expected_generation);
      if (conflict) return conflict;
      const cap = body.capability || "coding";
      const { slot, reused } = ensureSlot(ws, cap);
      ctxSeq += 1;
      const cid = `ctx-ts-${ctxSeq}`;
      const info = {
        context_id: cid,
        workspace_id: ws.id,
        workspace_generation: ws.generation,
        capability: cap,
        provided_by: slot.capability,
        slot_id: slot.slot_id,
        language: body.language || "python",
        auto_attached: !reused,
        runtime_version: "3.12",
        cwd: body.cwd || "/workspace",
        execution_count: 0,
        created_at: new Date().toISOString(),
        last_used_at: new Date().toISOString(),
      };
      codeContexts.set(cid, { info, state: {} });
      return json(200, { success: true, data: info }, { ETag: `"${ws.generation}"` });
    }

    if (method === "POST" && parts.length === 7 && parts[3] === "code" && parts[4] === "contexts" && parts[6] === "execute") {
      const ctx = codeContexts.get(parts[5]);
      ctx.info.execution_count += 1;
      const code = String(body.code || "");
      let stdout = "";
      let result = "";
      if (code.includes("total =")) {
        ctx.state.total = 42;
      } else {
        const val = ctx.state.total ?? 0;
        stdout = `total=${val}\n`;
        result = String(val);
      }
      return json(200, {
        success: true,
        data: {
          context_id: ctx.info.context_id,
          workspace_id: ctx.info.workspace_id,
          capability: ctx.info.capability,
          provided_by: ctx.info.provided_by,
          slot_id: ctx.info.slot_id,
          execution_count: ctx.info.execution_count,
          stdout,
          stderr: "",
          result,
          duration_ms: 4,
        },
      });
    }

    if (method === "DELETE" && parts.length === 6 && parts[3] === "code" && parts[4] === "contexts") {
      codeContexts.delete(parts[5]);
      return json(200, { success: true, data: { context_id: parts[5], deleted: true } });
    }

    if (method === "POST" && parts.length === 6 && parts[3] === "capabilities" && parts[5] === "ensure") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, body.expected_generation);
      if (conflict) return conflict;
      const cap = parts[4];
      const { slot, reused } = ensureSlot(ws, cap);
      return json(
        200,
        {
          success: true,
          data: {
            workspace_id: ws.id,
            workspace_generation: ws.generation,
            requested_capability: cap,
            provided_by: slot.capability,
            reused,
            slot,
          },
        },
        { ETag: `"${ws.generation}"` }
      );
    }

    if (method === "POST" && parts.length === 4 && parts[3] === "slots") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, body.expected_generation);
      if (conflict) return conflict;
      const { slot } = ensureSlot(ws, body.capability);
      return json(200, { success: true, data: slot });
    }

    if (method === "POST" && parts.length === 6 && parts[5] === "grants") {
      const ws = workspaces.get(parts[2]);
      const cap = parts[4];
      if (body.auto_attach) {
        ensureSlot(ws, cap);
      }
      return json(200, {
        success: true,
        data: {
          grant_id: "grt-ts-1",
          grant_token: "once-grt-ts-1",
          origin: `http://${cap}-slot.localhost:8085`,
          redeem_url: `http://${cap}-slot.localhost:8085/_sandbox/redeem`,
          access_mode: body.access_mode || "control",
          expires_at: new Date(Date.now() + 300_000).toISOString(),
        },
      });
    }

    if (method === "POST" && parts.length === 4 && parts[3] === "snapshots") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, body.expected_generation);
      if (conflict) return conflict;
      snapSeq += 1;
      const sid = `snap-ts-${snapSeq}`;
      const snap = {
        snapshot_id: sid,
        workspace_id: ws.id,
        workspace_generation: ws.generation,
        sha256: "a".repeat(64),
        archive_bytes: 1024,
        expanded_bytes: 4096,
        entry_count: 3,
        name: body.name || "",
        description: body.description || "",
        created_at: new Date().toISOString(),
      };
      snapshots.set(sid, snap);
      return json(200, { success: true, data: snap });
    }

    if (method === "POST" && parts.length === 6 && parts[3] === "snapshots" && parts[5] === "restore") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, body.expected_generation);
      if (conflict) return conflict;
      return json(200, { success: true, data: snapshots.get(parts[4]) });
    }

    if (method === "DELETE" && parts.length === 3 && parts[1] === "snapshots") {
      snapshots.delete(parts[2]);
      return json(200, { success: true, data: { snapshot_id: parts[2], deleted: true } });
    }

    if (method === "DELETE" && parts.length === 3 && parts[1] === "grants") {
      return json(200, { success: true, data: { grant_id: parts[2], revoked: "true" } });
    }
    if (method === "DELETE" && parts.length === 5 && parts[3] === "slots") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, undefined);
      if (conflict) return conflict;
      ws.slots = ws.slots.filter((s) => s.capability !== parts[4]);
      return json(200, { success: true, data: { workspace_id: ws.id, capability: parts[4] } });
    }
    if (method === "DELETE" && parts.length === 3 && parts[1] === "workspaces") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, undefined);
      if (conflict) return conflict;
      workspaces.delete(ws.id);
      return json(200, { success: true, data: { id: ws.id } });
    }
    return json(404, { success: false, code: "not_found" });
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const token = opts.mock ? "mock-ts-token" : opts.token;
  if (!token) {
    throw new Error("set SANDBOX_TOKEN or pass --token (or run with --mock)");
  }

  const client = new SandboxClient({
    endpoint: opts.endpoint,
    apiToken: token,
    fetchImpl: opts.mock ? makeMockComposableFetch(token) : undefined,
  });

  const caps = await client.listCapabilities();
  console.log("[1/8] Enabled capabilities:", caps.map((c) => `${c.id} (${c.adapter})`).join(", "));

  const ws = await client.createWorkspace({ id: opts.workspaceId, capabilities: ["coding"] });
  console.log(`[2/8] Created lean workspace ${ws.id} (generation=${ws.generation}, ETag=${ws.etag})`);

  let ctxId;
  let snapId;
  let slotAttached = false;
  try {
    const execRes = await client.execInWorkspace(ws.id, {
      command: "echo hello-plug-and-play",
      expectedGeneration: ws.generation,
      ifMatch: ws.etag,
    });
    console.log(
      `[3/8] Auto-routed workspace exec -> slot=${execRes.provided_by} ` +
        `(auto_attached=${execRes.auto_attached}, exit=${execRes.result.exit_code}, stdout=${JSON.stringify(execRes.result.stdout.trim())})`
    );

    const ctx = await client.createWorkspaceCodeContext(ws.id, {
      language: "python",
      expectedGeneration: ws.generation,
      ifMatch: ws.etag,
    });
    ctxId = ctx.context_id;
    await client.executeWorkspaceCode(ws.id, ctxId, "total = 6 * 7");
    const cell2 = await client.executeWorkspaceCode(ws.id, ctxId, "print(f'total={total}'); total");
    console.log(
      `[4/8] Stateful Python kernel ${ctxId} on slot=${ctx.provided_by} ` +
        `(cell#2 stdout=${JSON.stringify(cell2.stdout.trim())}, result=${JSON.stringify(cell2.result)})`
    );
    await client.deleteWorkspaceCodeContext(ws.id, ctxId);
    ctxId = undefined;

    const ensured1 = await client.ensureCapability(ws.id, opts.capability, {
      expectedGeneration: ws.generation,
      ifMatch: ws.etag,
    });
    slotAttached = true;
    const ensured2 = await client.ensureCapability(ws.id, opts.capability, {
      expectedGeneration: ws.generation,
      ifMatch: ws.etag,
    });
    console.log(
      `[5/8] Plug-in ensure ${opts.capability} -> provided_by=${ensured1.provided_by} ` +
        `(1st reused=${ensured1.reused}, 2nd reused=${ensured2.reused}, web=${ensured1.slot.web_accessible})`
    );

    if (ensured1.slot.web_accessible) {
      const grant = await client.issueSlotGrant(ws.id, opts.capability, { autoAttach: true });
      console.log(`[6/8] Issued one-call autoAttach Grant ${grant.grant_id} -> ${grant.origin}`);
      const rev = await client.revokeGrant(grant.grant_id);
      console.log(`      Immediately revoked Grant ${rev.grant_id} (revoked=${rev.revoked})`);
    } else {
      console.log("[6/8] Capability is non-web; skipping browser Grant issuance");
    }

    try {
      const snap = await client.createSnapshot(ws.id, {
        name: "checkpoint-1",
        description: "pre-detach workspace state",
        expectedGeneration: ws.generation,
        ifMatch: ws.etag,
      });
      snapId = snap.snapshot_id;
      const restored = await client.restoreSnapshot(ws.id, snapId, {
        expectedGeneration: ws.generation,
        ifMatch: ws.etag,
      });
      console.log(
        `[7/8] Workspace snapshot ${snap.snapshot_id} (sha256=${snap.sha256.slice(0, 12)}..., ` +
          `entries=${snap.entry_count}) restored cleanly -> ${restored.snapshot_id}`
      );
    } catch (err) {
      if (err instanceof SandboxError && err.status === 503 && err.code === "snapshots_unavailable") {
        console.log("[7/8] Workspace snapshots disabled on server; skipping checkpoint step");
      } else {
        throw err;
      }
    }

    if (opts.capability !== "coding") {
      const det = await client.detachSlot(ws.id, opts.capability, { ifMatch: ws.etag });
      slotAttached = false;
      console.log(`      Detached on-demand plugin slot ${det.capability} with If-Match=${ws.etag}`);
    }
  } finally {
    if (ctxId) {
      await client.deleteWorkspaceCodeContext(ws.id, ctxId).catch(() => {});
    }
    if (snapId) {
      await client.deleteSnapshot(snapId).catch(() => {});
    }
    if (slotAttached && opts.capability !== "coding") {
      await client.detachSlot(ws.id, opts.capability, { ifMatch: ws.etag }).catch(() => {});
    }
    const del = await client.destroyWorkspace(ws.id, { expectedGeneration: ws.generation });
    console.log(`[8/8] Destroyed workspace ${del.id} cleanly`);
  }

  if (opts.mock) {
    const ws2 = await client.createWorkspace({ id: opts.workspaceId, capabilities: ["coding"] });
    try {
      await client.ensureCapability(ws2.id, opts.capability, { expectedGeneration: ws.generation });
      throw new Error("expected 409 Conflict");
    } catch (err) {
      if (err instanceof SandboxError && err.status === 409) {
        console.log(`[bonus] Stale generation (${ws.generation} vs ${ws2.generation}) rejected with HTTP 409 (${err.code})`);
      } else {
        throw err;
      }
    } finally {
      await client.destroyWorkspace(ws2.id, { ifMatch: ws2.etag });
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
