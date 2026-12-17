#!/usr/bin/env node
/**
 * End-to-end /composable/* walkthrough using the zero-dependency TypeScript/Node SDK.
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
  const workspaces = new Map();
  return async (url, init = {}) => {
    const u = new URL(url);
    const method = init.method || "GET";
    const headers = init.headers || {};
    const body = init.body ? JSON.parse(init.body) : undefined;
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
    if (method === "POST" && parts.length === 4 && parts[3] === "slots") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, body.expected_generation);
      if (conflict) return conflict;
      const slot = {
        capability: body.capability,
        slot_id: `${ws.id}-${body.capability}-${ws.generation}`,
        state: "ready",
        web_accessible: body.capability === "vscode" || body.capability === "jupyter",
        created_at: new Date().toISOString(),
      };
      ws.slots.push(slot);
      return json(200, { success: true, data: slot });
    }
    if (method === "POST" && parts.length === 6 && parts[5] === "grants") {
      const cap = parts[4];
      return json(200, {
        success: true,
        data: {
          grant_id: "grt-ts-1",
          grant_token: "once-grt-ts-1",
          origin: `http://${cap}-slot.localhost:8085`,
          redeem_url: `http://${cap}-slot.localhost:8085/_sandbox/redeem`,
          expires_at: new Date(Date.now() + 300_000).toISOString(),
        },
      });
    }
    if (method === "DELETE" && parts.length === 3 && parts[1] === "grants") {
      return json(200, { success: true, data: { grant_id: parts[2], revoked: "true" } });
    }
    if (method === "DELETE" && parts.length === 5 && parts[3] === "slots") {
      const ws = workspaces.get(parts[2]);
      const conflict = checkGen(ws, undefined);
      if (conflict) return conflict;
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
  console.log("[1/7] Enabled capabilities:", caps.map((c) => `${c.id} (${c.adapter})`).join(", "));

  const ws = await client.createWorkspace({ id: opts.workspaceId, capabilities: ["coding"] });
  console.log(`[2/7] Created workspace ${ws.id} (generation=${ws.generation}, ETag=${ws.etag})`);

  try {
    const slot = await client.attachSlot(ws.id, {
      capability: opts.capability,
      expectedGeneration: ws.generation,
      ifMatch: ws.etag,
    });
    console.log(`[3/7] Hot-attached slot ${slot.capability} (slot_id=${slot.slot_id}, web=${slot.web_accessible})`);

    if (slot.web_accessible) {
      const grant = await client.issueSlotGrant(ws.id, opts.capability);
      console.log(`[4/7] Issued one-time Grant ${grant.grant_id} -> ${grant.origin}`);
      const rev = await client.revokeGrant(grant.grant_id);
      console.log(`[5/7] Immediately revoked Grant ${rev.grant_id} (revoked=${rev.revoked})`);
    }

    const det = await client.detachSlot(ws.id, opts.capability, { ifMatch: ws.etag });
    console.log(`[6/7] Detached slot ${det.capability} with If-Match=${ws.etag}`);
  } finally {
    const del = await client.destroyWorkspace(ws.id, { expectedGeneration: ws.generation });
    console.log(`[7/7] Destroyed workspace ${del.id} cleanly`);
  }

  if (opts.mock) {
    const ws2 = await client.createWorkspace({ id: opts.workspaceId, capabilities: ["coding"] });
    try {
      await client.attachSlot(ws2.id, { capability: opts.capability, expectedGeneration: ws.generation });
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
