#!/usr/bin/env node
/**
 * Zero-dependency TypeScript/Node SDK quickstart for sandbox.
 *
 * Usage:
 *   # Self-contained mock mode (no server needed):
 *   node examples/sdk-quickstart/typescript_quickstart.mjs --mock
 *
 *   # Against a live `sandbox serve` instance:
 *   SANDBOX_URL=http://127.0.0.1:8080 node examples/sdk-quickstart/typescript_quickstart.mjs
 */

import { SandboxClient } from "../../sdk/typescript/dist/index.js";

function parseArgs(argv) {
  const args = {
    mock: false,
    endpoint: process.env.SANDBOX_URL || "http://127.0.0.1:8080",
    token: process.env.SANDBOX_TOKEN || undefined,
  };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--mock") args.mock = true;
    else if (argv[i] === "--endpoint" && argv[i + 1]) args.endpoint = argv[++i];
    else if (argv[i] === "--token" && argv[i + 1]) args.token = argv[++i];
  }
  return args;
}

function makeMockFetch() {
  const instances = new Map();
  return async (url, init = {}) => {
    const u = new URL(url);
    const method = init.method || "GET";
    const body = init.body ? JSON.parse(init.body) : undefined;
    const json = (status, payload) =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { "Content-Type": "application/json" },
      });

    if (method === "GET" && u.pathname === "/health") {
      return json(200, { success: true, data: { status: "ok" } });
    }
    if (method === "POST" && u.pathname === "/instances") {
      const id = `sb-ts-${instances.size + 1}`;
      instances.set(id, { id, ...body, state: "created" });
      return json(201, { success: true, data: { id } });
    }
    if (method === "POST" && u.pathname.endsWith("/start")) {
      return json(200, { success: true, data: { state: "running" } });
    }
    if (method === "POST" && u.pathname.endsWith("/exec")) {
      return json(200, {
        success: true,
        data: { stdout: `[mock-exec] ${body.command} (APP_ENV=${body.env?.APP_ENV || ""})\n`, stderr: "", exit_code: 0 },
      });
    }
    if (method === "POST" && u.pathname.endsWith("/stop")) {
      return json(200, { success: true, data: { state: "stopped" } });
    }
    if (method === "DELETE" && u.pathname.startsWith("/instances/")) {
      const id = decodeURIComponent(u.pathname.split("/")[2]);
      instances.delete(id);
      return json(200, { success: true, data: { id } });
    }
    if (method === "GET" && u.pathname === "/composable/capabilities") {
      return json(200, {
        success: true,
        data: [
          { id: "coding", adapter: "exec", workspace_mount_mode: "rw", web_accessible: false },
          { id: "vscode", adapter: "web-vscode", workspace_mount_mode: "rw", web_accessible: true },
        ],
      });
    }
    return json(404, { success: false, code: "not_found" });
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const client = new SandboxClient({
    endpoint: opts.endpoint,
    apiToken: opts.token,
    fetchImpl: opts.mock ? makeMockFetch() : undefined,
  });

  const health = await client.health();
  console.log("[1/5] Health:", JSON.stringify(health));

  const created = await client.createInstance({
    name: "ts-quickstart",
    workload: "shell",
    workspace_volume: "ws-ts-quickstart",
  });
  const id = created?.data?.id ?? created?.id;
  console.log("[2/5] Created instance:", id);

  let mainErr = null;
  try {
    await client.startInstance(id);
    const execRes = await client.execCommand(id, {
      command: "echo hello-from-typescript",
      cwd: "/mnt/user-data/workspace",
      env: { APP_ENV: "ts-quickstart" },
      timeout_seconds: 15,
    });
    console.log("[3/5] Exec output:", execRes.data.stdout.trim(), `(exit=${execRes.data.exit_code})`);

    if (opts.mock || opts.token) {
      try {
        const caps = await client.listCapabilities();
        console.log("[4/5] Discovered composable capabilities:", caps.map((c) => c.id).join(", "));
      } catch (err) {
        console.log("[4/5] Composable discovery skipped:", err.message);
      }
    } else {
      console.log("[4/5] Composable discovery skipped (pass --token when [composable] is enabled)");
    }
  } catch (err) {
    mainErr = err;
    throw err;
  } finally {
    try {
      await client.stopInstance(id);
    } catch (stopErr) {
      if (!(stopErr?.status === 404 || stopErr?.status === 409)) {
        console.warn(`[5/5] Warning: stopInstance(${id}) failed before removal:`, stopErr.message);
      }
    }
    try {
      await client.removeInstance(id);
      console.log(`[5/5] Stopped & removed instance ${id} cleanly`);
    } catch (rmErr) {
      if (rmErr?.status !== 404) {
        if (!mainErr) {
          throw rmErr;
        }
        console.warn(`[5/5] Warning: removeInstance(${id}) failed:`, rmErr.message);
      }
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
