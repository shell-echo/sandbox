import assert from "node:assert/strict";
import test from "node:test";

import {
  DESKTOP_CONTROL_CHANNEL,
  PROTOCOL_BROWSER_LIVE,
  PROTOCOL_DESKTOP,
  PROTOCOL_TERMINAL,
  SandboxClient,
  SandboxError,
  SandboxViewer,
  TERMINAL_TICKET_SUBPROTOCOL_PREFIX,
} from "../dist/index.js";

function makeFakePeerConnection() {
  const transceivers = [];
  const channels = [];
  const sent = [];
  const pc = {
    connectionState: "new",
    iceGatheringState: "complete",
    localDescription: null,
    remoteDescription: null,
    ontrack: null,
    onconnectionstatechange: null,
    onicegatheringstatechange: null,
    closed: false,
    addTransceiver(kind, init) {
      transceivers.push({ kind, init });
    },
    createDataChannel(label, init) {
      const dc = {
        label,
        init,
        readyState: "open",
        onmessage: null,
        onclose: null,
        send(data) {
          sent.push(JSON.parse(data));
        },
        close() {
          dc.readyState = "closed";
        },
      };
      channels.push(dc);
      return dc;
    },
    async createOffer() {
      return { type: "offer", sdp: "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 VP8/90000\r\na=recvonly\r\n" };
    },
    async setLocalDescription(desc) {
      pc.localDescription = desc;
    },
    async setRemoteDescription(desc) {
      pc.remoteDescription = desc;
      pc.connectionState = "connected";
      pc.onconnectionstatechange?.();
      pc.ontrack?.({ streams: [{ id: "live-stream-1" }] });
    },
    close() {
      pc.closed = true;
    },
  };
  return { pc, transceivers, channels, sent };
}

test("SandboxClient execCommand forwards structured env and timeout", async () => {
  let captured = null;
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok-1",
    fetchImpl: async (url, init) => {
      captured = { url, init, body: JSON.parse(init.body) };
      return new Response(JSON.stringify({ success: true, data: { stdout: "ok\n", stderr: "", exit_code: 0 } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });

  const res = await client.execCommand("inst-1", {
    command: "echo $FOO",
    cwd: "/mnt/user-data/workspace",
    env: { FOO: "bar" },
    timeout_seconds: 30,
  });
  assert.equal(captured.url, "http://127.0.0.1:8080/instances/inst-1/exec");
  assert.equal(captured.init.headers.Authorization, "Bearer tok-1");
  assert.deepEqual(captured.body.env, { FOO: "bar" });
  assert.equal(res.data.exit_code, 0);
});

test("SandboxClient composable discovery, workspace/slot lifecycle, ETag/If-Match, and grants", async () => {
  const calls = [];
  let generation = 0;
  const workspaces = new Map();
  let gatewayEnabled = true;

  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok-composable",
    fetchImpl: async (url, init = {}) => {
      const parsed = new URL(url);
      const method = init.method ?? "GET";
      const body = init.body ? JSON.parse(init.body) : undefined;
      const headers = init.headers ?? {};
      calls.push({ method, path: parsed.pathname + parsed.search, headers, body });

      if (headers.Authorization !== "Bearer tok-composable") {
        return new Response(
          JSON.stringify({ code: "unauthorized", message: "auth required", success: false }),
          { status: 401, headers: { "Content-Type": "application/json" } }
        );
      }

      if (method === "GET" && parsed.pathname === "/composable/capabilities") {
        return new Response(
          JSON.stringify({
            code: "ok",
            message: "success",
            success: true,
            data: [
              {
                id: "coding",
                adapter: "exec",
                description: "Coding baseline",
                workspace_mount_mode: "rw",
                web_accessible: false,
              },
              {
                id: "vscode",
                adapter: "web-vscode",
                description: "On-demand VS Code",
                workspace_mount_mode: "rw",
                web_accessible: gatewayEnabled,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (method === "POST" && parsed.pathname === "/composable/workspaces") {
        generation += 1;
        const ws = {
          id: body.id,
          generation,
          state: "ready",
          slots: body.capabilities.map((cap) => ({
            capability: cap,
            slot_id: `${body.id}-${cap}-${generation}`,
            state: "ready",
            web_accessible: cap === "vscode" && gatewayEnabled,
            created_at: "2026-12-17T00:00:00Z",
          })),
          created_at: "2026-12-17T00:00:00Z",
          updated_at: "2026-12-17T00:00:00Z",
        };
        workspaces.set(ws.id, ws);
        return new Response(
          JSON.stringify({ code: "ok", message: "success", success: true, data: ws }),
          {
            status: 200,
            headers: { "Content-Type": "application/json", ETag: `"${generation}"` },
          }
        );
      }

      if (method === "GET" && parsed.pathname === "/composable/workspaces") {
        return new Response(
          JSON.stringify({
            code: "ok",
            message: "success",
            success: true,
            data: [...workspaces.values()],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      const inspectMatch = parsed.pathname.match(/^\/composable\/workspaces\/([^/]+)$/);
      if (method === "GET" && inspectMatch) {
        const ws = workspaces.get(decodeURIComponent(inspectMatch[1]));
        if (!ws) {
          return new Response(JSON.stringify({ code: "instance_not_found", success: false }), { status: 404 });
        }
        return new Response(
          JSON.stringify({ code: "ok", message: "success", success: true, data: ws }),
          {
            status: 200,
            headers: { "Content-Type": "application/json", ETag: `"${ws.generation}"` },
          }
        );
      }

      const checkGen = (ws, bodyGen) => {
        const rawIfMatch = headers["If-Match"];
        const qGen = parsed.searchParams.get("expected_generation");
        const parsedIfMatch = rawIfMatch ? Number(String(rawIfMatch).replaceAll('"', "")) : undefined;
        const parsedQ = qGen ? Number(qGen) : undefined;
        const expected = bodyGen ?? parsedIfMatch ?? parsedQ;
        if (expected !== undefined && expected !== ws.generation) {
          return new Response(
            JSON.stringify({ code: "instance_workspace_busy", message: "stale generation", success: false }),
            { status: 409, headers: { "Content-Type": "application/json" } }
          );
        }
        return null;
      };

      const attachMatch = parsed.pathname.match(/^\/composable\/workspaces\/([^/]+)\/slots$/);
      if (method === "POST" && attachMatch) {
        const ws = workspaces.get(decodeURIComponent(attachMatch[1]));
        const conflict = checkGen(ws, body.expected_generation);
        if (conflict) return conflict;
        const slot = {
          capability: body.capability,
          slot_id: `${ws.id}-${body.capability}-${ws.generation}`,
          state: "ready",
          access_mode: body.access_mode ?? "control",
          web_accessible: body.capability === "vscode" && gatewayEnabled,
          created_at: "2026-12-17T00:00:02Z",
        };
        ws.slots.push(slot);
        return new Response(
          JSON.stringify({ code: "ok", message: "success", success: true, data: slot }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      const grantMatch = parsed.pathname.match(/^\/composable\/workspaces\/([^/]+)\/slots\/([^/]+)\/grants$/);
      if (method === "POST" && grantMatch) {
        if (!gatewayEnabled) {
          return new Response(
            JSON.stringify({ code: "gateway_unavailable", message: "web gateway is not enabled" }),
            { status: 503, headers: { "Content-Type": "application/json" } }
          );
        }
        const cap = decodeURIComponent(grantMatch[2]);
        return new Response(
          JSON.stringify({
            code: "ok",
            message: "success",
            success: true,
            data: {
              grant_id: "grt-1",
              grant_token: "tok-once-1",
              origin: `http://${cap}-slot.localhost:8085`,
              redeem_url: `http://${cap}-slot.localhost:8085/_sandbox/redeem`,
              access_mode: body?.access_mode ?? "control",
              expires_at: "2026-12-17T00:05:00Z",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      const revokeMatch = parsed.pathname.match(/^\/composable\/grants\/([^/]+)$/);
      if (method === "DELETE" && revokeMatch) {
        const gid = decodeURIComponent(revokeMatch[1]);
        return new Response(
          JSON.stringify({
            code: "ok",
            message: "success",
            success: true,
            data: { grant_id: gid, revoked: "true" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      const detachMatch = parsed.pathname.match(/^\/composable\/workspaces\/([^/]+)\/slots\/([^/]+)$/);
      if (method === "DELETE" && detachMatch) {
        const ws = workspaces.get(decodeURIComponent(detachMatch[1]));
        const conflict = checkGen(ws, undefined);
        if (conflict) return conflict;
        const cap = decodeURIComponent(detachMatch[2]);
        ws.slots = ws.slots.filter((s) => s.capability !== cap);
        return new Response(
          JSON.stringify({
            code: "ok",
            message: "success",
            success: true,
            data: { workspace_id: ws.id, capability: cap },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      if (method === "DELETE" && inspectMatch) {
        const ws = workspaces.get(decodeURIComponent(inspectMatch[1]));
        const conflict = checkGen(ws, undefined);
        if (conflict) return conflict;
        workspaces.delete(ws.id);
        return new Response(
          JSON.stringify({ code: "ok", message: "success", success: true, data: { id: ws.id } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }

      return new Response("not found", { status: 404 });
    },
  });

  const caps = await client.listCapabilities();
  assert.deepEqual(
    caps.map((c) => c.id),
    ["coding", "vscode"]
  );

  const ws = await client.createWorkspace({ id: "ws-ts", capabilities: ["coding"] });
  assert.equal(ws.id, "ws-ts");
  assert.equal(ws.generation, 1);
  assert.equal(ws.etag, '"1"');

  const listed = await client.listWorkspaces();
  assert.equal(listed.length, 1);

  const slot = await client.attachSlot("ws-ts", {
    capability: "vscode",
    expectedGeneration: ws.generation,
    ifMatch: ws.etag,
  });
  assert.equal(slot.capability, "vscode");
  assert.equal(slot.web_accessible, true);
  assert.deepEqual(calls.at(-1).body, { capability: "vscode", expected_generation: 1 });
  assert.equal(calls.at(-1).headers["If-Match"], '"1"');

  const inspected = await client.inspectWorkspace("ws-ts");
  assert.equal(inspected.etag, '"1"');
  assert.equal(inspected.slots.length, 2);

  const grant = await client.issueSlotGrant("ws-ts", "vscode");
  assert.equal(grant.grant_id, "grt-1");
  assert.match(grant.redeem_url, /\/_sandbox\/redeem$/);

  const revoked = await client.revokeGrant("grt-1");
  assert.deepEqual(revoked, { grant_id: "grt-1", revoked: true });

  const detached = await client.detachSlot("ws-ts", "vscode", {
    expectedGeneration: 1,
    ifMatch: 1,
  });
  assert.deepEqual(detached, { workspace_id: "ws-ts", capability: "vscode" });
  assert.equal(calls.at(-1).path, "/composable/workspaces/ws-ts/slots/vscode?expected_generation=1");
  assert.equal(calls.at(-1).headers["If-Match"], '"1"');

  // Destroy gen 1 -> recreate gen 2 -> stale gen 1 attach fails with 409 Conflict.
  const deleted = await client.destroyWorkspace("ws-ts", { ifMatch: inspected.etag });
  assert.deepEqual(deleted, { id: "ws-ts" });

  const ws2 = await client.createWorkspace({ id: "ws-ts", capabilities: ["coding"] });
  assert.equal(ws2.generation, 2);
  assert.equal(ws2.etag, '"2"');

  // Omit expected_generation completely when not supplied; forward access_mode when specified.
  await client.attachSlot("ws-ts", { capability: "vscode", accessMode: "view" });
  assert.deepEqual(calls.at(-1).body, { capability: "vscode", access_mode: "view" });

  await client.issueSlotGrant("ws-ts", "vscode", { accessMode: "view" });
  assert.deepEqual(calls.at(-1).body, { access_mode: "view" });

  await assert.rejects(() => client.attachSlot("ws-ts", { capability: "vscode", accessMode: "admin" }), /accessMode/);
  await assert.rejects(() => client.issueSlotGrant("ws-ts", "vscode", { accessMode: "rw" }), /accessMode/);

  await assert.rejects(
    () => client.attachSlot("ws-ts", { capability: "vscode", expectedGeneration: 1 }),
    (err) => err instanceof SandboxError && err.status === 409 && err.code === "instance_workspace_busy"
  );

  gatewayEnabled = false;
  await assert.rejects(
    () => client.issueSlotGrant("ws-ts", "vscode"),
    (err) => err instanceof SandboxError && err.status === 503 && err.code === "gateway_unavailable"
  );

  // Client-side validation rejects 0 / negative / empty preconditions before hitting network.
  await assert.rejects(() => client.attachSlot("ws-ts", { capability: "vscode", expectedGeneration: 0 }), /positive/);
  await assert.rejects(() => client.detachSlot("ws-ts", "vscode", { ifMatch: 0 }), /positive/);
  await assert.rejects(() => client.destroyWorkspace("ws-ts", { ifMatch: "  " }), /non-empty/);
  await assert.rejects(() => client.revokeGrant(""), /safe single path segment/);

  // P1-1: Reject '.', '..', slashes, and invalid capability IDs before constructing request URLs.
  const callsBefore = calls.length;
  for (const badCap of ["..", ".", "a/b", "VSCode", "-bad", "bad-"]) {
    await assert.rejects(() => client.detachSlot("ws-ts", badCap), /must match/);
    await assert.rejects(() => client.attachSlot("ws-ts", { capability: badCap }), /must match/);
    await assert.rejects(() => client.issueSlotGrant("ws-ts", badCap), /must match/);
  }
  for (const badId of ["..", ".", "ws/1", "ws\\1", "ws?x=1", "ws#frag"]) {
    await assert.rejects(() => client.inspectWorkspace(badId), /safe single path segment/);
    await assert.rejects(() => client.destroyWorkspace(badId), /safe single path segment/);
    await assert.rejects(() => client.revokeGrant(badId), /safe single path segment/);
  }
  assert.equal(calls.length, callsBefore);
});

test("SandboxClient rejects HTTP 200 success:false, missing confirmation fields, and redirects on composable routes", async () => {
  let nextResponse = () => new Response(JSON.stringify({ success: false, code: "denied", data: null }), { status: 200 });
  let capturedRedirect = null;
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    fetchImpl: async (_url, init = {}) => {
      capturedRedirect = init.redirect;
      return nextResponse();
    },
  });

  // HTTP 200 with success:false raises SandboxError.
  await assert.rejects(
    () => client.revokeGrant("grt-1"),
    (err) => err instanceof SandboxError && err.status === 200 && err.code === "denied"
  );
  assert.equal(capturedRedirect, "manual");

  // Missing revoked flag throws instead of defaulting to true.
  nextResponse = () => new Response(JSON.stringify({ success: true, data: { grant_id: "grt-1" } }), { status: 200 });
  await assert.rejects(() => client.revokeGrant("grt-1"), /invalid/);

  // Explicit revoked:false is preserved accurately.
  nextResponse = () => new Response(JSON.stringify({ success: true, data: { grant_id: "grt-1", revoked: false } }), { status: 200 });
  assert.deepEqual(await client.revokeGrant("grt-1"), { grant_id: "grt-1", revoked: false });

  // 307 redirect is rejected instead of followed.
  nextResponse = () => new Response("", { status: 307, headers: { Location: "/composable/workspaces/ws-1" } });
  await assert.rejects(
    () => client.detachSlot("ws-1", "vscode"),
    (err) => err instanceof SandboxError && err.status === 307
  );

  // Mismatched workspace_id/id confirmation throws.
  nextResponse = () => new Response(JSON.stringify({ success: true, data: { id: "wrong-ws" } }), { status: 200 });
  await assert.rejects(() => client.destroyWorkspace("ws-1"), /mismatch/);

  // H2: Explicit accessMode:"view" fails closed if server omits or mismatches
  // access_mode, and issueSlotGrant performs compensating revokeGrant!
  const revokedGrants = [];
  const strictClient = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    fetchImpl: async (url, init = {}) => {
      const u = new URL(String(url));
      const method = (init.method || "GET").toUpperCase();
      if (method === "POST" && u.pathname.endsWith("/slots")) {
        return new Response(
          JSON.stringify({ success: true, data: { capability: "vscode", slot_id: "s1", state: "ready" } }),
          { status: 200 }
        );
      }
      if (method === "POST" && u.pathname.endsWith("/grants")) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              grant_id: "grt-old-ts",
              grant_token: "tok-danger",
              origin: "http://s1.localhost:8085",
              redeem_url: "http://s1.localhost:8085/_sandbox/redeem",
              expires_at: "2026-12-17T00:05:00Z",
            },
          }),
          { status: 200 }
        );
      }
      if (method === "DELETE" && u.pathname.startsWith("/composable/grants/")) {
        revokedGrants.push(u.pathname.split("/").pop());
        return new Response(
          JSON.stringify({ success: true, data: { grant_id: "grt-old-ts", revoked: true } }),
          { status: 200 }
        );
      }
      return new Response("not found", { status: 404 });
    },
  });
  await assert.rejects(() => strictClient.attachSlot("ws-1", { capability: "vscode", accessMode: "view" }), /access_mode mismatch/);
  await assert.rejects(() => strictClient.issueSlotGrant("ws-1", "vscode", { accessMode: "view" }), /access_mode mismatch/);
  assert.deepEqual(revokedGrants, ["grt-old-ts"]);

  // Ordinary management routes explicitly disable HTTP redirects (redirect: "error").
  nextResponse = () => new Response(JSON.stringify({ success: true, data: { exit_code: 0, stdout: "", stderr: "" } }), { status: 200 });
  await client.execCommand("sb-1", { command: "echo hi" });
  assert.equal(capturedRedirect, "error");
});

test("SandboxViewer desktop control connects, binds video, sends input, and cleans up", async () => {
  const { pc, transceivers, channels, sent } = makeFakePeerConnection();
  const videoEl = { srcObject: null, played: false, play() { this.played = true; } };
  const states = [];
  let capturedReq = null;

  const viewer = new SandboxViewer({
    gatewayURI: "https://gateway.example.test/desktop/live",
    connectionTicket: "ticket-xyz",
    mode: "desktop",
    accessMode: "control",
    videoElement: videoEl,
    desktopMedia: { width: 1280, height: 720, maxFPS: 30, maxVideoBitrateKbps: 2000 },
    recordingConsentReference: "consent-01",
    onStateChange: (s) => states.push(s),
    peerConnectionFactory: () => pc,
    fetchImpl: async (url, init) => {
      capturedReq = { url, headers: init.headers, redirect: init.redirect, body: JSON.parse(init.body) };
      return new Response(
        JSON.stringify({
          answer: { type: "answer", sdp: "v=0\r\n" },
          connection_id: "conn-1",
          access_mode: "control",
          media: { video_codec: "video/VP8", width: 1280, height: 720, max_fps: 30, max_video_bitrate_kbps: 2000 },
          source_width: 1920,
          source_height: 1080,
          coordinate_space: "video",
          recording_mode: "required",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    },
  });

  const session = await viewer.connect();
  assert.equal(session.connectionId, "conn-1");
  assert.equal(session.recordingMode, "required");
  assert.equal(session.videoWidth, 1280);
  assert.equal(session.videoHeight, 720);
  assert.equal(session.sourceWidth, 1920);
  assert.equal(session.sourceHeight, 1080);
  assert.equal(session.coordinateSpace, "video");
  assert.equal(capturedReq.redirect, "error");
  assert.equal(capturedReq.headers.Authorization, "Ticket ticket-xyz");
  assert.equal(capturedReq.body.media.video_codec, "video/VP8");
  assert.equal(capturedReq.body.control_data_channel, true);
  assert.equal(capturedReq.body.recording_consent_reference, "consent-01");
  assert.equal(transceivers[0].kind, "video");
  assert.equal(channels[0].label, DESKTOP_CONTROL_CHANNEL);
  assert.deepEqual(videoEl.srcObject, { id: "live-stream-1" });
  assert.equal(videoEl.played, true);
  assert.equal(viewer.currentState, "connected");

  const seq1 = viewer.sendControlAction({ kind: "pointer", event: "move", x: 100, y: 200 });
  const seq2 = viewer.sendTextInput("你好世界");
  const seq3 = viewer.requestResync();
  assert.equal(seq1, 1);
  assert.equal(seq2, 2);
  assert.equal(seq3, 3);
  assert.equal(sent[0].type, "input");
  assert.equal(sent[1].type, "input");
  assert.equal(sent[1].action.kind, "text");
  assert.equal(sent[1].action.event, "insert_text");
  assert.equal(sent[1].action.text, "你好世界");
  assert.equal(sent[2].type, "stream.resync");

  // Single-use ticket cannot be reused.
  await assert.rejects(() => viewer.connect(), /already consumed/);

  viewer.disconnect();
  assert.equal(pc.closed, true);
  assert.equal(videoEl.srcObject, null);
  assert.ok(states.includes("connected"));
  assert.ok(states.includes("disconnected"));
});

test("SandboxViewer surfaces 403 revocation and attaches .webm recordings", async () => {
  const { pc } = makeFakePeerConnection();
  let revokedReason = "";

  const viewer = new SandboxViewer({
    gatewayURI: "https://gateway.example.test/browser/live",
    connectionTicket: "ticket-revoked",
    mode: "browser",
    accessMode: "view",
    onRevoked: (r) => { revokedReason = r; },
    peerConnectionFactory: () => pc,
    fetchImpl: async () => new Response("revoked", { status: 403 }),
  });

  await assert.rejects(() => viewer.connect(), (err) => err instanceof SandboxError && err.status === 403);
  assert.equal(viewer.currentState, "revoked");
  assert.match(revokedReason, /403/);
  assert.equal(pc.closed, true);

  const recVideo = { srcObject: "old", src: "", controls: false, playsInline: false };
  SandboxViewer.attachRecording(recVideo, "/web/recordings/rec_01/video.webm");
  assert.equal(recVideo.srcObject, null);
  assert.equal(recVideo.src, "/web/recordings/rec_01/video.webm");
  assert.equal(recVideo.controls, true);
});

test("SandboxViewer.fromGrant auto-dispatches desktop, browser, and coding terminal grants", async () => {
  assert.equal(SandboxViewer.modeFromProfile(PROTOCOL_DESKTOP), "desktop");
  assert.equal(SandboxViewer.modeFromProfile(PROTOCOL_BROWSER_LIVE), "browser");
  assert.equal(SandboxViewer.modeFromProfile(PROTOCOL_TERMINAL), "terminal");
  assert.throws(() => SandboxViewer.modeFromProfile("unknown-profile"), /Unsupported/);

  let wsCaptured = null;
  const sentBytes = [];
  const termChunks = [];
  const termEl = { textContent: "", scrollTop: 0, scrollHeight: 120 };

  const viewer = SandboxViewer.fromGrant(
    {
      connection_id: "conn-term-1",
      protocol_profile: PROTOCOL_TERMINAL,
      access_mode: "control",
      gateway_uri: "wss://app.example.test/terminal",
      connection_ticket: "ticket-coding-123456789012345678901234567890",
    },
    {
      terminalElement: termEl,
      onTerminalData: (text) => termChunks.push(text),
      webSocketFactory: (url, protocols) => {
        wsCaptured = { url, protocols };
        const ws = {
          readyState: 1,
          binaryType: "",
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send(data) {
            sentBytes.push(data);
          },
          close() {
            ws.readyState = 3;
          },
        };
        queueMicrotask(() => {
          ws.onopen?.();
          ws.onmessage?.({ data: new TextEncoder().encode("hello coding\n").buffer });
        });
        return ws;
      },
    }
  );

  assert.equal(viewer.mode, "terminal");
  const session = await viewer.connect();
  assert.equal(session.mode, "terminal");
  assert.equal(session.connectionId, "conn-term-1");
  assert.equal(wsCaptured.url, "wss://app.example.test/terminal");
  assert.deepEqual(wsCaptured.protocols, [
    PROTOCOL_TERMINAL,
    `${TERMINAL_TICKET_SUBPROTOCOL_PREFIX}ticket-coding-123456789012345678901234567890`,
  ]);

  await new Promise((r) => setTimeout(r, 10));
  assert.equal(termChunks.join(""), "hello coding\n");
  assert.equal(termEl.textContent, "hello coding\n");
  assert.equal(termEl.scrollTop, 120);

  viewer.sendTerminalInput("ls -la\n");
  assert.equal(new TextDecoder().decode(sentBytes[0]), "ls -la\n");
  viewer.disconnect();
  assert.equal(viewer.currentState, "disconnected");
});

test("SandboxViewer cleans up PeerConnection on WebRTC exceptions, concurrent connect, and mid-signaling disconnect", async () => {
  // 1. setRemoteDescription error cleans up PeerConnection and transitions to failed.
  const { pc: pcFail } = makeFakePeerConnection();
  pcFail.setRemoteDescription = async () => {
    throw new Error("SDP mismatch");
  };
  const viewerFail = new SandboxViewer({
    gatewayURI: "https://gateway.example.test/desktop/live",
    connectionTicket: "ticket-sdp-fail",
    mode: "desktop",
    peerConnectionFactory: () => pcFail,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          answer: { type: "answer", sdp: "v=0\r\n" },
          connection_id: "conn-fail",
          access_mode: "view",
          recording_mode: "disabled",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      ),
  });
  await assert.rejects(() => viewerFail.connect(), /SDP mismatch/);
  assert.equal(pcFail.closed, true);
  assert.equal(viewerFail.currentState, "failed");

  // 2. Concurrent connect() consumes ticket synchronously so second call fails immediately;
  //    disconnect() aborts in-flight fetch signal and suppresses stale callbacks.
  const { pc: pcAbort } = makeFakePeerConnection();
  let observedSignal = null;
  let releaseFetch = null;
  const states = [];
  const viewerAbort = new SandboxViewer({
    gatewayURI: "https://gateway.example.test/desktop/live",
    connectionTicket: "ticket-abort",
    mode: "desktop",
    onStateChange: (s, _d, r) => states.push({ s, r }),
    peerConnectionFactory: () => pcAbort,
    fetchImpl: async (_url, init) => {
      observedSignal = init.signal;
      await new Promise((resolve) => {
        releaseFetch = resolve;
      });
      return new Response("{}", { status: 200 });
    },
  });

  const p1 = viewerAbort.connect();
  await assert.rejects(() => viewerAbort.connect(), /already consumed/);
  await new Promise((r) => setTimeout(r, 5));
  viewerAbort.disconnect();
  assert.equal(observedSignal?.aborted, true);
  assert.equal(pcAbort.closed, true);
  assert.equal(viewerAbort.currentState, "disconnected");
  releaseFetch?.();
  await assert.rejects(() => p1, /aborted/);
  // Stale callback after disconnect must be ignored.
  pcAbort.connectionState = "connected";
  pcAbort.onconnectionstatechange?.();
  assert.equal(viewerAbort.currentState, "disconnected");
});

test("SandboxViewer distinguishes Terminal 1008 revocation from WebRTC peer disconnect", async () => {
  // 1. Mid-session Terminal WS 1008 close triggers revoked + onRevoked.
  let activeWs = null;
  let revokedReason = "";
  const termViewer = SandboxViewer.fromGrant(
    {
      connection_id: "conn-term-rev",
      protocol_profile: PROTOCOL_TERMINAL,
      access_mode: "control",
      gateway_uri: "wss://app.example.test/terminal",
      connection_ticket: "ticket-term-rev-123456789012345678901234567890",
    },
    {
      onRevoked: (r) => {
        revokedReason = r;
      },
      webSocketFactory: () => {
        activeWs = {
          readyState: 1,
          binaryType: "",
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send() {},
          close() {
            this.readyState = 3;
          },
        };
        queueMicrotask(() => activeWs.onopen?.());
        return activeWs;
      },
    }
  );
  await termViewer.connect();
  assert.equal(termViewer.currentState, "connected");
  activeWs.onclose?.({ code: 1008, reason: "authority revoked" });
  assert.equal(termViewer.currentState, "revoked");
  assert.equal(revokedReason, "authority revoked");

  // 2. Mid-session WebRTC peer teardown surfaces as disconnected (reason="network") without fabricating onRevoked.
  const { pc } = makeFakePeerConnection();
  let rtcRevoked = false;
  let lastReason = undefined;
  const rtcViewer = new SandboxViewer({
    gatewayURI: "https://gateway.example.test/desktop/live",
    connectionTicket: "ticket-rtc-drop",
    mode: "desktop",
    onRevoked: () => {
      rtcRevoked = true;
    },
    onStateChange: (_s, _d, r) => {
      lastReason = r;
    },
    peerConnectionFactory: () => pc,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          answer: { type: "answer", sdp: "v=0\r\n" },
          connection_id: "conn-rtc",
          access_mode: "view",
          recording_mode: "disabled",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      ),
  });
  await rtcViewer.connect();
  assert.equal(rtcViewer.currentState, "connected");
  pc.connectionState = "disconnected";
  pc.onconnectionstatechange?.();
  assert.equal(rtcViewer.currentState, "disconnected");
  assert.equal(lastReason, "network");
  assert.equal(rtcRevoked, false);
});

test("SandboxViewer settles re-entrant disconnect callbacks and blocks late events after failure", async () => {
  // 1. Re-entrant disconnect() inside onStateChange("connecting") rejects immediately (never hangs).
  let wsConstructed = false;
  let reentrantViewer = null;
  reentrantViewer = SandboxViewer.fromGrant(
    {
      connection_id: "conn-re1",
      protocol_profile: PROTOCOL_TERMINAL,
      access_mode: "control",
      gateway_uri: "wss://app.example.test/terminal",
      connection_ticket: "ticket-re1-12345678901234567890123456789012",
    },
    {
      onStateChange: (s) => {
        if (s === "connecting") {
          reentrantViewer.disconnect();
        }
      },
      webSocketFactory: () => {
        wsConstructed = true;
        throw new Error("should not construct ws after re-entrant disconnect");
      },
    }
  );
  await assert.rejects(() => reentrantViewer.connect(), /aborted/);
  assert.equal(wsConstructed, false);
  assert.equal(reentrantViewer.currentState, "disconnected");

  // 2. Re-entrant disconnect() inside onStateChange("connected") rejects instead of resolving disconnected session.
  let reentrantViewer2 = null;
  reentrantViewer2 = SandboxViewer.fromGrant(
    {
      connection_id: "conn-re2",
      protocol_profile: PROTOCOL_TERMINAL,
      access_mode: "control",
      gateway_uri: "wss://app.example.test/terminal",
      connection_ticket: "ticket-re2-12345678901234567890123456789012",
    },
    {
      onStateChange: (s) => {
        if (s === "connected") {
          reentrantViewer2.disconnect();
        }
      },
      webSocketFactory: () => {
        const ws = {
          readyState: 1,
          binaryType: "",
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send() {},
          close() {
            ws.readyState = 3;
          },
        };
        queueMicrotask(() => ws.onopen?.());
        return ws;
      },
    }
  );
  await assert.rejects(() => reentrantViewer2.connect(), /aborted/);
  assert.equal(reentrantViewer2.currentState, "disconnected");

  // 3. Late PeerConnection "connected" event after failure MUST NOT resurrect failed state.
  const { pc: pcLate } = makeFakePeerConnection();
  pcLate.setRemoteDescription = async () => {
    throw new Error("boom");
  };
  const lateViewer = new SandboxViewer({
    gatewayURI: "https://gateway.example.test/desktop/live",
    connectionTicket: "ticket-late",
    mode: "desktop",
    peerConnectionFactory: () => pcLate,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          answer: { type: "answer", sdp: "v=0\r\n" },
          connection_id: "conn-late",
          access_mode: "view",
          recording_mode: "disabled",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      ),
  });
  await assert.rejects(() => lateViewer.connect(), /boom/);
  assert.equal(lateViewer.currentState, "failed");
  pcLate.connectionState = "connected";
  pcLate.onconnectionstatechange?.();
  assert.equal(lateViewer.currentState, "failed");

  // 4. Native PeerConnection "failed" event tears down transport and cannot be resurrected by late "connected".
  const { pc: pcNativeFail } = makeFakePeerConnection();
  const nativeFailViewer = new SandboxViewer({
    gatewayURI: "https://gateway.example.test/desktop/live",
    connectionTicket: "ticket-native-fail",
    mode: "desktop",
    peerConnectionFactory: () => pcNativeFail,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          answer: { type: "answer", sdp: "v=0\r\n" },
          connection_id: "conn-nf",
          access_mode: "view",
          recording_mode: "disabled",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      ),
  });
  await nativeFailViewer.connect();
  assert.equal(nativeFailViewer.currentState, "connected");
  pcNativeFail.connectionState = "failed";
  pcNativeFail.onconnectionstatechange?.();
  assert.equal(nativeFailViewer.currentState, "failed");
  assert.equal(pcNativeFail.closed, true);
  // Late connected event MUST be ignored.
  pcNativeFail.connectionState = "connected";
  pcNativeFail.onconnectionstatechange?.();
  assert.equal(nativeFailViewer.currentState, "failed");
});

test("SDK hardening: instance ID path validation, compensating revoke errors, viewer view-mode guards", async () => {
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    timeoutMs: 5000,
    fetchImpl: async () => new Response(JSON.stringify({ success: true, data: {} }), { status: 200 }),
  });

  // Instance lifecycle methods reject unsafe path segments.
  for (const badId of ["..", "../admin", "sb/1", "sb?x=1"]) {
    assert.throws(() => client.inspectInstance(badId), /safe single path segment/);
    assert.throws(() => client.startInstance(badId), /safe single path segment/);
    assert.throws(() => client.stopInstance(badId), /safe single path segment/);
    assert.throws(() => client.removeInstance(badId), /safe single path segment/);
    assert.throws(() => client.execCommand(badId, { command: "id" }), /safe single path segment/);
  }

  // Compensating revoke failure surfaces grant_id in thrown error.
  const failRevokeClient = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    fetchImpl: async (url, init = {}) => {
      const u = new URL(String(url));
      if (init.method === "POST" && u.pathname.endsWith("/grants")) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              grant_id: "grt-leak-ts",
              grant_token: "tok-danger",
              origin: "http://s1.localhost:8085",
              redeem_url: "http://s1.localhost:8085/_sandbox/redeem",
              access_mode: "control",
              expires_at: "2026-12-17T00:05:00Z",
            },
          }),
          { status: 200 }
        );
      }
      if (init.method === "DELETE" && u.pathname.startsWith("/composable/grants/")) {
        return new Response(
          JSON.stringify({ success: true, data: { grant_id: "grt-leak-ts", revoked: false } }),
          { status: 200 }
        );
      }
      return new Response("not found", { status: 404 });
    },
  });
  await assert.rejects(
    () => failRevokeClient.issueSlotGrant("ws-1", "vscode", { accessMode: "view" }),
    /grt-leak-ts.*revoked=false/
  );

  // Viewer rejects sendTerminalInput when accessMode === "view".
  const viewTermViewer = new SandboxViewer({
    gatewayURI: "wss://app.example.test/terminal",
    connectionTicket: "ticket-view-term",
    mode: "terminal",
    accessMode: "view",
    webSocketFactory: () => {
      const ws = { readyState: 1, binaryType: "", onopen: null, onmessage: null, onerror: null, onclose: null, send() {}, close() {} };
      queueMicrotask(() => ws.onopen?.());
      return ws;
    },
  });
  await viewTermViewer.connect();
  assert.throws(() => viewTermViewer.sendTerminalInput("ls\n"), /view mode/);
  viewTermViewer.disconnect();

  // Viewer syncs accessMode when gateway downgrades control -> view in signaling answer,
  // and handles rejecting videoElement.play() without unhandled rejection.
  const { pc } = makeFakePeerConnection();
  const rejectPlayVideo = {
    srcObject: null,
    play() {
      return Promise.reject(new Error("autoplay blocked"));
    },
  };
  const downgradedViewer = new SandboxViewer({
    gatewayURI: "https://gateway.example.test/desktop/live",
    connectionTicket: "ticket-downgrade",
    mode: "desktop",
    accessMode: "control",
    videoElement: rejectPlayVideo,
    peerConnectionFactory: () => pc,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          answer: { type: "answer", sdp: "v=0\r\n" },
          connection_id: "conn-dg",
          access_mode: "view",
          recording_mode: "disabled",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      ),
  });
  const sess = await downgradedViewer.connect();
  assert.equal(sess.accessMode, "view");
  assert.throws(() => downgradedViewer.sendControlAction({ kind: "pointer" }), /accessMode='control'/);
  downgradedViewer.disconnect();
});

test("SandboxClient rejects invalid JSON on HTTP 200 and streams SSE exec jobs", async () => {
  // Regression for non-JSON HTTP 200 responses (e.g. proxy HTML login page / truncated JSON).
  for (const badBody of ["<html><body>Sign in</body></html>", '{"success":true,"data":']) {
    const htmlClient = new SandboxClient({
      endpoint: "http://127.0.0.1:8080",
      fetchImpl: async () => new Response(badBody, { status: 200, headers: { "Content-Type": "text/html" } }),
    });
    await assert.rejects(
      () => htmlClient.health(),
      (err) => err instanceof SandboxError && err.status === 200 && /invalid JSON/.test(err.message)
    );
  }

  // Async streaming exec jobs: start, poll, SSE stream (chunk + keepalive + done), cancel.
  const calls = [];
  const ssePayload = [
    ": keepalive",
    "",
    "id: 1",
    "event: chunk",
    'data: {"seq":1,"stream":"stdout","data":"step-1\\n","time":"2026-12-18T00:00:00Z"}',
    "",
    "id: 2",
    "event: chunk",
    'data: {"seq":2,"stream":"stderr","data":"warn\\n","time":"2026-12-18T00:00:01Z"}',
    "",
    "id: 2",
    "event: done",
    'data: {"job_id":"job-1","instance_id":"sb-1","state":"exited","exit_code":0,"truncated":false,"output_bytes":12,"next_seq":2,"started_at":"2026-12-18T00:00:00Z"}',
    "",
  ].join("\n");

  const streamClient = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    fetchImpl: async (url, init = {}) => {
      const u = new URL(String(url));
      calls.push({ method: init.method, path: u.pathname + u.search });
      if (init.method === "POST" && u.pathname === "/instances/sb-1/exec/jobs") {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              job_id: "job-1",
              instance_id: "sb-1",
              state: "running",
              truncated: false,
              output_bytes: 0,
              next_seq: 0,
              started_at: "2026-12-18T00:00:00Z",
            },
          }),
          { status: 200 }
        );
      }
      if (init.method === "GET" && u.pathname === "/instances/sb-1/exec/jobs/job-1") {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              job_id: "job-1",
              instance_id: "sb-1",
              state: "exited",
              exit_code: 0,
              truncated: false,
              output_bytes: 12,
              next_seq: 2,
              started_at: "2026-12-18T00:00:00Z",
            },
          }),
          { status: 200 }
        );
      }
      if (init.method === "GET" && u.pathname === "/instances/sb-1/exec/jobs/job-1/stream") {
        const enc = new TextEncoder();
        const body = new ReadableStream({
          start(controller) {
            controller.enqueue(enc.encode(ssePayload.slice(0, 45)));
            controller.enqueue(enc.encode(ssePayload.slice(45)));
            controller.close();
          },
        });
        return new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream" } });
      }
      if (init.method === "POST" && u.pathname === "/instances/sb-1/exec/jobs/job-1/cancel") {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              job_id: "job-1",
              instance_id: "sb-1",
              state: "cancelled",
              truncated: false,
              output_bytes: 0,
              next_seq: 0,
              started_at: "2026-12-18T00:00:00Z",
            },
          }),
          { status: 200 }
        );
      }
      return new Response("not found", { status: 404 });
    },
  });

  const started = await streamClient.startExecJob("sb-1", { command: "echo hi", idle_timeout_seconds: 15 });
  assert.equal(started.job_id, "job-1");
  const events = [];
  for await (const evt of streamClient.streamExecJob("sb-1", "job-1")) {
    events.push(evt);
  }
  assert.equal(events.length, 3);
  assert.equal(events[0].event, "chunk");
  assert.equal(events[0].data.data, "step-1\n");
  assert.equal(events[1].event, "chunk");
  assert.equal(events[1].data.stream, "stderr");
  assert.equal(events[2].event, "done");
  assert.equal(events[2].data.state, "exited");

  const polled = await streamClient.pollExecJob("sb-1", "job-1", 2);
  assert.equal(polled.state, "exited");
  const cancelled = await streamClient.cancelExecJob("sb-1", "job-1");
  assert.equal(cancelled.state, "cancelled");
  assert.ok(calls.some((c) => c.path === "/instances/sb-1/exec/jobs/job-1?after_seq=2"));
});

test("SandboxClient composable workspace snapshot create, list, restore, and delete", async () => {
  const snapRecord = {
    snapshot_id: "snap-ts-1",
    workspace_id: "ws-1",
    workspace_generation: 2,
    name: "checkpoint-1",
    sha256: "sha256:deadbeef",
    archive_bytes: 2048,
    expanded_bytes: 1024,
    entry_count: 4,
    created_at: "2026-12-18T00:00:00Z",
  };
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    fetchImpl: async (url, init = {}) => {
      const u = new URL(String(url));
      const m = (init.method || "GET").toUpperCase();
      if (m === "POST" && u.pathname === "/composable/workspaces/ws-1/snapshots") {
        return new Response(JSON.stringify({ success: true, data: snapRecord }), { status: 200 });
      }
      if (m === "GET" && (u.pathname === "/composable/snapshots" || u.pathname === "/composable/workspaces/ws-1/snapshots")) {
        return new Response(JSON.stringify({ success: true, data: [snapRecord] }), { status: 200 });
      }
      if (m === "POST" && u.pathname === "/composable/workspaces/ws-2/snapshots/snap-ts-1/restore") {
        return new Response(JSON.stringify({ success: true, data: snapRecord }), { status: 200 });
      }
      if (m === "DELETE" && u.pathname === "/composable/snapshots/snap-ts-1") {
        return new Response(JSON.stringify({ success: true, data: { snapshot_id: "snap-ts-1", deleted: true } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    },
  });

  const created = await client.createSnapshot("ws-1", { name: "checkpoint-1", expectedGeneration: 2, ifMatch: 2 });
  assert.equal(created.snapshot_id, "snap-ts-1");
  assert.equal((await client.listSnapshots()).length, 1);
  assert.equal((await client.listSnapshots("ws-1")).length, 1);
  const restored = await client.restoreSnapshot("ws-2", "snap-ts-1", { expectedGeneration: 1 });
  assert.equal(restored.snapshot_id, "snap-ts-1");
  const deleted = await client.deleteSnapshot("snap-ts-1");
  assert.deepEqual(deleted, { snapshot_id: "snap-ts-1", deleted: true });
  await assert.rejects(() => client.deleteSnapshot("../evil"), /safe single path segment/);
});

test("SandboxClient stateful Python code interpreter create, list, execute, reset, and delete", async () => {
  const ctxRecord = {
    context_id: "ctx_ts1234",
    instance_id: "sb-1",
    language: "python",
    runtime_version: "3.15.3",
    execution_count: 0,
    created_at: "2026-12-18T00:00:00Z",
    last_used_at: "2026-12-18T00:00:00Z",
  };
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    fetchImpl: async (url, init = {}) => {
      const u = new URL(String(url));
      const m = (init.method || "GET").toUpperCase();
      if (m === "POST" && u.pathname === "/instances/sb-1/code/contexts") {
        return new Response(JSON.stringify({ success: true, data: ctxRecord }), { status: 200 });
      }
      if (m === "GET" && u.pathname === "/instances/sb-1/code/contexts") {
        return new Response(JSON.stringify({ success: true, data: [ctxRecord] }), { status: 200 });
      }
      if (m === "POST" && u.pathname === "/instances/sb-1/code/contexts/ctx_ts1234/execute") {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              context_id: "ctx_ts1234",
              instance_id: "sb-1",
              execution_count: 1,
              result: "42",
              stdout: "ok\n",
              stderr: "",
              display_data: [{ mime_type: "text/html", data: "<b>42</b>" }],
              duration_ms: 4,
            },
          }),
          { status: 200 }
        );
      }
      if (m === "POST" && u.pathname === "/instances/sb-1/code/contexts/ctx_ts1234/reset") {
        return new Response(JSON.stringify({ success: true, data: ctxRecord }), { status: 200 });
      }
      if (m === "DELETE" && u.pathname === "/instances/sb-1/code/contexts/ctx_ts1234") {
        return new Response(JSON.stringify({ success: true, data: { context_id: "ctx_ts1234", deleted: true } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    },
  });

  const created = await client.createCodeContext("sb-1", { language: "python" });
  assert.equal(created.context_id, "ctx_ts1234");
  assert.equal((await client.listCodeContexts("sb-1")).length, 1);
  const res = await client.executeCode("sb-1", "ctx_ts1234", "40 + 2", { timeoutSeconds: 15 });
  assert.equal(res.result, "42");
  assert.equal(res.display_data?.[0]?.mime_type, "text/html");
  const reset = await client.resetCodeContext("sb-1", "ctx_ts1234");
  assert.equal(reset.execution_count, 0);
  const deleted = await client.deleteCodeContext("sb-1", "ctx_ts1234");
  assert.deepEqual(deleted, { context_id: "ctx_ts1234", deleted: true });
  await assert.rejects(() => client.deleteCodeContext("sb-1", "../bad"), /safe single path segment/);
});

test("SandboxClient plug-and-play ensureCapability, execInWorkspace, and autoAttach grant", async () => {
  let grantBody = null;
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    fetchImpl: async (url, init = {}) => {
      const u = new URL(String(url));
      const m = (init.method || "GET").toUpperCase();
      if (m === "POST" && u.pathname === "/composable/workspaces/ws-1/capabilities/browser/ensure") {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              workspace_id: "ws-1",
              workspace_generation: 1,
              requested_capability: "browser",
              provided_by: "browser",
              reused: false,
              slot: {
                capability: "browser",
                slot_id: "slot-b1",
                access_mode: "control",
                state: "ready",
                web_accessible: false,
                created_at: "2026-12-18T00:00:00Z",
              },
            },
          }),
          { status: 200, headers: { ETag: '"1"' } }
        );
      }
      if (m === "POST" && u.pathname === "/composable/workspaces/ws-1/exec") {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              workspace_id: "ws-1",
              workspace_generation: 1,
              capability: "coding",
              provided_by: "coding",
              slot_id: "slot-c1",
              auto_attached: true,
              result: { stdout: "ok\n", stderr: "", exit_code: 0 },
            },
          }),
          { status: 200, headers: { ETag: '"1"' } }
        );
      }
      if (m === "POST" && u.pathname === "/composable/workspaces/ws-1/slots/vscode/grants") {
        grantBody = JSON.parse(String(init.body || "{}"));
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              grant_id: "grt-auto",
              grant_token: "tok-auto",
              origin: "http://s.localhost:8085",
              redeem_url: "http://s.localhost:8085/_sandbox/redeem",
              access_mode: "view",
              expires_at: "2026-12-18T01:00:00Z",
            },
          }),
          { status: 200 }
        );
      }
      return new Response("not found", { status: 404 });
    },
  });

  const ensured = await client.ensureCapability("ws-1", "browser", { accessMode: "control", expectedGeneration: 1 });
  assert.equal(ensured.reused, false);
  assert.equal(ensured.etag, '"1"');
  const ex = await client.execInWorkspace("ws-1", { command: "echo ok", timeout_seconds: 15 });
  assert.equal(ex.auto_attached, true);
  assert.equal(ex.result.stdout, "ok\n");
  const grant = await client.issueSlotGrant("ws-1", "vscode", { accessMode: "view", autoAttach: true });
  assert.equal(grant.grant_id, "grt-auto");
  assert.deepEqual(grantBody, { access_mode: "view", auto_attach: true });
});

test("SandboxClient workspace-level stateful Python code interpreter methods", async () => {
  const ctxRecord = {
    context_id: "ctx_ws_ts1",
    workspace_id: "ws-1",
    workspace_generation: 1,
    capability: "coding",
    provided_by: "coding",
    slot_id: "slot-c1",
    auto_attached: true,
    language: "python",
    execution_count: 0,
    created_at: "2026-12-18T00:00:00Z",
    last_used_at: "2026-12-18T00:00:00Z",
  };
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    fetchImpl: async (url, init = {}) => {
      const u = new URL(String(url));
      const m = (init.method || "GET").toUpperCase();
      if (m === "POST" && u.pathname === "/composable/workspaces/ws-1/code/contexts") {
        return new Response(JSON.stringify({ success: true, data: ctxRecord }), { status: 200, headers: { ETag: '"1"' } });
      }
      if (m === "GET" && u.pathname === "/composable/workspaces/ws-1/code/contexts") {
        return new Response(JSON.stringify({ success: true, data: [ctxRecord] }), { status: 200 });
      }
      if (m === "POST" && u.pathname === "/composable/workspaces/ws-1/code/contexts/ctx_ws_ts1/execute") {
        return new Response(
          JSON.stringify({
            success: true,
            data: { context_id: "ctx_ws_ts1", workspace_id: "ws-1", capability: "coding", provided_by: "coding", slot_id: "slot-c1", execution_count: 1, result: "42", stdout: "", stderr: "", duration_ms: 2 },
          }),
          { status: 200 }
        );
      }
      if (m === "POST" && u.pathname === "/composable/workspaces/ws-1/code/contexts/ctx_ws_ts1/reset") {
        return new Response(JSON.stringify({ success: true, data: ctxRecord }), { status: 200 });
      }
      if (m === "DELETE" && u.pathname === "/composable/workspaces/ws-1/code/contexts/ctx_ws_ts1") {
        return new Response(JSON.stringify({ success: true, data: { context_id: "ctx_ws_ts1", deleted: true } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    },
  });

  const created = await client.createWorkspaceCodeContext("ws-1", { expectedGeneration: 1 });
  assert.equal(created.context_id, "ctx_ws_ts1");
  assert.equal(created.etag, '"1"');
  assert.equal((await client.listWorkspaceCodeContexts("ws-1")).length, 1);
  const res = await client.executeWorkspaceCode("ws-1", "ctx_ws_ts1", "40+2", { timeoutSeconds: 10 });
  assert.equal(res.result, "42");
  const reset = await client.resetWorkspaceCodeContext("ws-1", "ctx_ws_ts1");
  assert.equal(reset.execution_count, 0);
  const del = await client.deleteWorkspaceCodeContext("ws-1", "ctx_ws_ts1");
  assert.deepEqual(del, { context_id: "ctx_ws_ts1", deleted: true });
});

test("captureSlotFrame handles PNG, WebP, 304 Not Modified, and validation", async () => {
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const etag = '"cafebabe"';
  const calls = [];
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok",
    fetchImpl: async (url, init = {}) => {
      const u = new URL(String(url));
      calls.push({ path: u.pathname + u.search, headers: init.headers || {} });
      if (init.headers && init.headers["If-None-Match"] === etag) {
        return new Response(null, {
          status: 304,
          headers: {
            ETag: etag,
            "Cache-Control": "no-store, private",
            "X-Sandbox-Generation": "7",
            "X-Sandbox-Slot-Generation": "3",
            "X-Sandbox-Frame-Seq": "2",
            "X-Sandbox-Captured-At": "2026-12-21T10:00:01Z",
          },
        });
      }
      if (u.searchParams.get("expected_generation") === "999") {
        return new Response(JSON.stringify({ code: "stale_generation", message: "conflict" }), { status: 409 });
      }
      const isWebP = u.searchParams.get("format") === "webp";
      return new Response(pngBytes, {
        status: 200,
        headers: {
          "Content-Type": isWebP ? "image/webp" : "image/png",
          "Cache-Control": "no-store, private",
          ETag: etag,
          "X-Sandbox-Generation": "7",
          "X-Sandbox-Slot-Generation": "3",
          "X-Sandbox-Frame-Seq": "1",
          "X-Sandbox-Captured-At": "2026-12-21T10:00:00Z",
          "X-Sandbox-Frame-Surface": "browser_page",
          "X-Sandbox-Frame-Width": "1280",
          "X-Sandbox-Frame-Height": "720",
          "X-Sandbox-Target-ID": "page-1",
        },
      });
    },
  });

  const frame = await client.captureSlotFrame("ws-1", "browser", {
    expectedGeneration: 7,
    expectedSlotGeneration: 3,
    maxWidth: 1280,
    format: "png",
    surface: "browser_page",
    targetId: "page-1",
  });
  assert.equal(frame.contentType, "image/png");
  assert.equal(frame.generation, 7);
  assert.equal(frame.slotGeneration, 3);
  assert.equal(frame.frameSeq, 1);
  assert.equal(frame.etag, etag);
  assert.equal(frame.notModified, false);
  assert.equal(frame.targetId, "page-1");
  assert.deepEqual(frame.data, pngBytes);
  assert.ok(calls[0].path.includes("expected_generation=7"));
  assert.ok(calls[0].path.includes("expected_slot_generation=3"));
  assert.ok(calls[0].path.includes("max_width=1280"));

  const nm = await client.captureSlotFrame("ws-1", "browser", { ifNoneMatch: etag });
  assert.equal(nm.notModified, true);
  assert.equal(nm.data.byteLength, 0);
  assert.equal(nm.frameSeq, 2);

  await assert.rejects(
    () => client.captureSlotFrame("ws-1", "browser", { expectedGeneration: 999 }),
    (err) => err instanceof SandboxError && err.status === 409
  );
  await assert.rejects(() => client.captureSlotFrame("ws-1", "browser", { maxWidth: 4096 }));
  const ok128 = await client.captureSlotFrame("ws-1", "browser", { targetId: "a".repeat(128) });
  assert.equal(ok128.frameSeq, 1);
  await assert.rejects(() => client.captureSlotFrame("ws-1", "browser", { targetId: "a".repeat(129) }));
});

test("Local Composable live connections & ControlLease interop seamlessly with SandboxViewer.fromGrant()", async () => {
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok-live",
    fetchImpl: async (url, init) => {
      const u = new URL(String(url));
      const method = init?.method ?? "GET";
      if (method === "POST" && u.pathname === "/composable/workspaces/ws-1/slots/coding/control-leases") {
        return new Response(
          JSON.stringify({
            code: 0,
            data: {
              control_lease_id: "ctl_live_1",
              workspace_id: "ws-1",
              workspace_generation: 7,
              slot: "coding",
              slot_generation: 2,
              holder_subject: "alice",
              control_fence: 1,
              acquired_at: "2026-12-21T12:00:00Z",
              expires_at: "2026-12-21T12:00:30Z",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (method === "POST" && u.pathname === "/composable/control-leases/ctl_live_1/renew") {
        return new Response(
          JSON.stringify({
            code: 0,
            data: {
              control_lease_id: "ctl_live_1",
              workspace_id: "ws-1",
              workspace_generation: 7,
              slot: "coding",
              slot_generation: 2,
              holder_subject: "alice",
              control_fence: 1,
              acquired_at: "2026-12-21T12:00:00Z",
              expires_at: "2026-12-21T12:01:00Z",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (method === "POST" && u.pathname === "/composable/workspaces/ws-1/slots/coding/connections") {
        return new Response(
          JSON.stringify({
            code: 0,
            data: {
              connection_id: "conn_live_1",
              workspace_id: "ws-1",
              workspace_generation: 7,
              slot: "coding",
              slot_generation: 2,
              protocol_profile: PROTOCOL_TERMINAL,
              access_mode: "control",
              gateway_uri: "ws://127.0.0.1:8086/live/terminal",
              connection_ticket: "ticket-local-live-123456789012345678901234567890",
              expires_at: "2026-12-21T12:01:00Z",
              control_lease_id: "ctl_live_1",
              control_fence: 1,
              control_lease_expires_at: "2026-12-21T12:01:00Z",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (method === "DELETE" && u.pathname === "/composable/connections/conn_live_1") {
        return new Response(
          JSON.stringify({ code: 0, data: { connection_id: "conn_live_1", revoked: true } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (method === "DELETE" && u.pathname === "/composable/control-leases/ctl_live_1") {
        return new Response(
          JSON.stringify({ code: 0, data: { control_lease_id: "ctl_live_1", released: true } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new Error(`unexpected ${method} ${u.pathname}`);
    },
  });

  const lease = await client.acquireComposableControlLease("ws-1", "coding", { expectedGeneration: 7, ttlSeconds: 30 });
  assert.equal(lease.control_lease_id, "ctl_live_1");
  assert.equal(lease.control_fence, 1);

  const renewed = await client.renewComposableControlLease(lease.control_lease_id, 60);
  assert.equal(renewed.expires_at, "2026-12-21T12:01:00Z");

  const conn = await client.issueComposableConnection("ws-1", "coding", {
    expectedGeneration: 7,
    protocolProfile: PROTOCOL_TERMINAL,
    accessMode: "control",
    expiresInSeconds: 60,
    controlLeaseId: lease.control_lease_id,
  });

  // Pass Local ComposableLiveConnection DIRECTLY into unmodified SandboxViewer.fromGrant()!
  let dialedProtocols = [];
  const viewer = SandboxViewer.fromGrant(conn, {
    webSocketFactory: (_url, protocols) => {
      dialedProtocols = protocols;
      const ws = {
        readyState: 1,
        binaryType: "",
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        send() {},
        close() {
          ws.readyState = 3;
        },
      };
      queueMicrotask(() => ws.onopen?.());
      return ws;
    },
  });
  const sess = await viewer.connect();
  assert.equal(sess.mode, "terminal");
  assert.equal(sess.connectionId, "conn_live_1");
  assert.equal(sess.accessMode, "control");
  assert.equal(dialedProtocols[0], PROTOCOL_TERMINAL);
  assert.ok(dialedProtocols[1].startsWith("product-ticket."));
  viewer.disconnect();

  const rev = await client.revokeComposableConnection(conn.connection_id);
  assert.equal(rev.revoked, true);

  const rel = await client.releaseComposableControlLease(lease.control_lease_id);
  assert.equal(rel.released, true);
});

test("SandboxViewer enforces TLS on non-loopback hosts, bounds terminal buffer, and sends resize frames", async () => {
  // 1. Cleartext ws: and http: MUST fail closed for non-loopback hosts.
  assert.throws(
    () =>
      new SandboxViewer({
        gatewayURI: "ws://gateway.example.test/live/terminal",
        connectionTicket: "ticket-1",
        mode: "terminal",
      }),
    /Refusing to send terminal connection ticket over cleartext ws:/
  );
  assert.throws(
    () =>
      new SandboxViewer({
        gatewayURI: "http://gateway.example.test/live/webrtc",
        connectionTicket: "ticket-1",
        mode: "desktop",
      }),
    /Refusing to send live connection ticket over cleartext http:/
  );

  // 2. Loopback cleartext is allowed by default for local dev, unless requireTLS=true.
  assert.throws(
    () =>
      new SandboxViewer({
        gatewayURI: "ws://127.0.0.1:8086/live/terminal",
        connectionTicket: "ticket-1",
        mode: "terminal",
        requireTLS: true,
      }),
    /cleartext ws:/
  );

  const sentFrames = [];
  let wsRef = null;
  const termEl = { textContent: "", scrollTop: 0, scrollHeight: 100 };
  const viewer = new SandboxViewer({
    gatewayURI: "ws://[::1]:8086/live/terminal",
    connectionTicket: "ticket-1",
    mode: "terminal",
    accessMode: "control",
    terminalElement: termEl,
    maxTerminalBufferChars: 1024,
    webSocketFactory: () => {
      const ws = {
        readyState: 1,
        binaryType: "",
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        send(data) {
          sentFrames.push(data);
        },
        close() {
          ws.readyState = 3;
        },
      };
      wsRef = ws;
      queueMicrotask(() => ws.onopen?.());
      return ws;
    },
  });

  await viewer.connect();
  // Ring buffer clamps DOM textContent to maxTerminalBufferChars.
  wsRef.onmessage?.({ data: "A".repeat(800) });
  wsRef.onmessage?.({ data: "B".repeat(600) });
  assert.equal(termEl.textContent.length, 1024);
  assert.equal(termEl.textContent, "A".repeat(424) + "B".repeat(600));

  // resizeTerminal sends exact JSON frame and rejects invalid dimensions.
  viewer.resizeTerminal(120, 40);
  assert.deepEqual(JSON.parse(sentFrames[0]), { type: "resize", cols: 120, rows: 40 });
  assert.throws(() => viewer.resizeTerminal(10, 40), /Invalid terminal dimensions/);
  assert.throws(() => viewer.resizeTerminal(120, 999), /Invalid terminal dimensions/);
  assert.throws(() => viewer.resizeTerminal(80.5, 24), /Invalid terminal dimensions/);
  viewer.disconnect();

  // View-only viewer rejects resizeTerminal.
  const viewOnly = new SandboxViewer({
    gatewayURI: "wss://gateway.example.test/live/terminal",
    connectionTicket: "ticket-2",
    mode: "terminal",
    accessMode: "view",
    webSocketFactory: () => {
      const ws = {
        readyState: 1,
        binaryType: "",
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        send() {},
        close() {
          ws.readyState = 3;
        },
      };
      queueMicrotask(() => ws.onopen?.());
      return ws;
    },
  });
  await viewOnly.connect();
  assert.throws(() => viewOnly.resizeTerminal(80, 24), /disabled in view mode/);
  viewOnly.disconnect();
});

test("SandboxClient normalizes exec timeouts and lists network policies", async () => {
  const seen = [];
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    token: "tok",
    fetchImpl: async (url, init) => {
      const parsed = new URL(String(url));
      seen.push({
        method: init?.method,
        path: parsed.pathname,
        body: init?.body ? JSON.parse(String(init.body)) : undefined,
      });
      if (parsed.pathname === "/composable/network-policies") {
        return new Response(
          JSON.stringify({
            success: true,
            data: [
              {
                ref: "dev-approved-web",
                mode: "allowlist",
                allowed_hosts: ["docs.python.org"],
                allowed_ports: [443],
                allow_redirects: false,
              },
              {
                ref: "public-research",
                mode: "public_web",
                allowed_hosts: [],
                denied_hosts: ["blocked.example.com"],
                allowed_ports: [80, 443],
                allow_redirects: true,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (parsed.pathname.endsWith("/exec/jobs")) {
        return new Response(
          JSON.stringify({
            success: true,
            data: { job_id: "job_1", state: "running", chunks: [] },
          }),
          { status: 202, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          success: true,
          data: { stdout: "ok", stderr: "", exit_code: 0 },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    },
  });

  await client.execCommand("inst-1", { command: "echo hi", timeout_seconds: 999.9 });
  assert.equal(seen[0].body.timeout_seconds, 300);

  await client.startExecJob("inst-1", {
    command: "echo hi",
    timeout_seconds: -5,
    idle_timeout_seconds: 500,
  });
  assert.equal(seen[1].body.timeout_seconds, 1);
  assert.equal(seen[1].body.idle_timeout_seconds, 300);

  const policies = await client.listNetworkPolicies();
  assert.equal(policies.length, 2);
  assert.equal(policies[0].ref, "dev-approved-web");
  assert.equal(policies[0].mode, "allowlist");
  assert.deepEqual(policies[0].allowed_hosts, ["docs.python.org"]);
  assert.deepEqual(policies[0].allowed_ports, [443]);
  assert.equal(policies[0].allow_redirects, false);
  assert.equal(policies[1].ref, "public-research");
  assert.equal(policies[1].mode, "public_web");
  assert.deepEqual(policies[1].denied_hosts, ["blocked.example.com"]);
  assert.equal(policies[1].allow_redirects, true);
});

test("SandboxClient composable slot recording lifecycle & HTTP Range streaming", async () => {
  const videoBytes = new TextEncoder().encode("0123456789_TS_WEBM_BYTES");
  const seen = [];
  const client = new SandboxClient({
    endpoint: "http://127.0.0.1:8080",
    apiToken: "tok-ts",
    fetchImpl: async (url, init = {}) => {
      const u = new URL(String(url));
      seen.push({ method: init.method ?? "GET", path: u.pathname, headers: init.headers ?? {} });
      if (init.method === "POST" && u.pathname === "/composable/workspaces/ws-1/slots/full/recordings") {
        return new Response(
          JSON.stringify({
            code: "ok",
            success: true,
            data: {
              recording_id: "rec_ts_0001",
              workspace_id: "ws-1",
              workspace_generation: 2,
              capability: "full",
              slot_id: "slot-1",
              slot_generation: 1,
              profile: "webm-vp8",
              surface: "desktop_display",
              state: "starting",
              playable: false,
              complete: false,
              media_start: { clock_id: "clk_ts1", first_pts_ms: 0 },
              progress: { media_time_ms: 0, bytes_written: 0, dropped_frames: 0 },
              created_at: "2026-12-22T10:00:00Z",
              updated_at: "2026-12-22T10:00:00Z",
              expires_at: "2026-12-22T11:00:00Z",
            },
          }),
          { status: 202, headers: { "Content-Type": "application/json", Location: "/composable/recordings/rec_ts_0001" } }
        );
      }
      if (u.pathname === "/composable/recordings/rec_ts_0001/clock") {
        return new Response(
          JSON.stringify({
            code: "ok",
            success: true,
            data: { clock_id: "clk_ts1", media_time_ms: 2100, state: "recording", sampled_at: "2026-12-22T10:00:02Z" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (init.method === "POST" && u.pathname === "/composable/recordings/rec_ts_0001/finalize") {
        return new Response(
          JSON.stringify({
            code: "ok",
            success: true,
            data: {
              recording_id: "rec_ts_0001",
              workspace_id: "ws-1",
              workspace_generation: 2,
              capability: "full",
              slot_id: "slot-1",
              slot_generation: 1,
              profile: "webm-vp8",
              surface: "desktop_display",
              state: "ready",
              playable: true,
              complete: true,
              stop_reason: "explicit_finalize",
              media_start: { clock_id: "clk_ts1", first_pts_ms: 0 },
              progress: { media_time_ms: 4000, bytes_written: videoBytes.byteLength, dropped_frames: 0 },
              media: {
                mime_type: "video/webm",
                codec: "vp8",
                width: 1280,
                height: 720,
                duration_ms: 4000,
                size_bytes: videoBytes.byteLength,
                seekable: true,
                keyframe_interval_ms: 2000,
              },
              etag: '"etag-ts"',
              created_at: "2026-12-22T10:00:00Z",
              updated_at: "2026-12-22T10:00:04Z",
              expires_at: "2026-12-22T11:00:04Z",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (u.pathname === "/composable/recordings/rec_ts_0001/video") {
        const hdrs = init.headers ?? {};
        if (hdrs.Range === "bytes=0-9") {
          return new Response(videoBytes.slice(0, 10), {
            status: 206,
            headers: {
              "Content-Type": "video/webm",
              "Accept-Ranges": "bytes",
              "Content-Range": `bytes 0-9/${videoBytes.byteLength}`,
              "Content-Length": "10",
              ETag: '"etag-ts"',
            },
          });
        }
        return new Response(videoBytes, {
          status: 200,
          headers: { "Content-Type": "video/webm", "Accept-Ranges": "bytes", "Content-Length": String(videoBytes.byteLength) },
        });
      }
      if (init.method === "DELETE" && u.pathname === "/composable/recordings/rec_ts_0001") {
        return new Response(
          JSON.stringify({ code: "ok", success: true, data: { recording_id: "rec_ts_0001", state: "deleted", deleted: true } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("not found", { status: 404 });
    },
  });

  const rec = await client.startSlotRecording("ws-1", "full", { idempotencyKey: "idem-ts-1", fps: 15 });
  assert.equal(rec.recording_id, "rec_ts_0001");
  const clk = await client.sampleRecordingClock(rec.recording_id);
  assert.equal(clk.media_time_ms, 2100);
  const fin = await client.finalizeRecording(rec.recording_id);
  assert.equal(fin.playable, true);
  assert.equal(fin.media?.seekable, true);
  const partial = await client.fetchRecordingVideo(rec.recording_id, { range: "bytes=0-9" });
  assert.equal(partial.status, 206);
  assert.equal(new TextDecoder().decode(await partial.response.arrayBuffer()), "0123456789");
  const del = await client.deleteRecording(rec.recording_id);
  assert.equal(del.deleted, true);
});

test("WorkspaceExecutionEnv.grep executes streaming grep distinguishing no-match, cap truncation, and errors", async () => {
  const { execFileSync } = await import("node:child_process");
  const { mkdirSync, mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { WorkspaceExecutionEnv } = await import("../dist/index.js");

  const dir = mkdtempSync(join(tmpdir(), "sbx-grep-ts-"));
  try {
    writeFileSync(join(dir, "a.ts"), "alpha\nneedle one\nneedle two\n", "utf8");
    // Write 350 matching files (3 lines x ~300 bytes each => >300 KiB even with grep -m 3 per file)
    // so head -n 3 deterministically closes the pipe and triggers real SIGPIPE (exit 141) in grep.
    const bulkDir = join(dir, "bulk");
    mkdirSync(bulkDir);
    const payload = `needle match ${"x".repeat(280)}\n`.repeat(3);
    for (let i = 0; i < 350; i++) {
      writeFileSync(join(bulkDir, `f${String(i).padStart(3, "0")}.ts`), payload, "utf8");
    }

    // Independently prove the raw grep -rnF -m 3 | head -n 3 pipeline yields exit 141.
    const probeRc = execFileSync(
      "/bin/sh",
      [
        "-c",
        `exec 3>&1; rc=$( { { grep -rnF -m 3 -- 'needle' '${bulkDir}' 3>&- || printf '%s\\n' $? >&4; } | head -n 3 >/dev/null; } 4>&1 ); printf '%s' "$rc"`,
      ],
      { encoding: "utf8" }
    );
    assert.equal(probeRc.trim(), "141");

    const seenCommands = [];
    const shellClient = {
      async execInWorkspace(_workspaceId, req) {
        seenCommands.push(req.command);
        const mapped = req.command.replaceAll("/mnt/user-data", dir);
        try {
          const stdout = execFileSync("/bin/sh", ["-c", mapped], { encoding: "utf8" });
          return { workspace_generation: 1, result: { stdout, stderr: "", exit_code: 0 } };
        } catch (err) {
          return {
            workspace_generation: 1,
            result: {
              stdout: String(err.stdout || ""),
              stderr: String(err.stderr || ""),
              exit_code: typeof err.status === "number" ? err.status : 1,
            },
          };
        }
      },
    };
    const env = new WorkspaceExecutionEnv(shellClient, "ws-grep-ts");

    // 1. Exit 0 (matches < cap)
    const matches = await env.grep("needle", "a.ts", 10);
    assert.equal(matches.length, 2);
    assert.equal(seenCommands[0].includes("|| true"), false);
    assert.equal(seenCommands[0].includes("matched=$("), false);

    // 2. Bounded streaming cap (verified SIGPIPE 141 handled cleanly)
    const capped = await env.grep("needle", "bulk", 3);
    assert.equal(capped.length, 3);

    // 3. Exit 1 (no matches) -> empty array
    const empty = await env.grep("definitely-no-match-xyz", ".");
    assert.deepEqual(empty, []);

    // 4. Real grep error: missing target AND unreadable file (grep exit 2) -> rejects
    await assert.rejects(() => env.grep("needle", "does-not-exist"), /grep failed/);
    if (typeof process.getuid === "function" && process.getuid() !== 0) {
      const { chmodSync } = await import("node:fs");
      const unreadable = join(dir, "unreadable.ts");
      writeFileSync(unreadable, "needle\n", "utf8");
      chmodSync(unreadable, 0o000);
      try {
        await assert.rejects(() => env.grep("needle", "unreadable.ts"), /grep failed \(2\)/);
      } finally {
        chmodSync(unreadable, 0o600);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
