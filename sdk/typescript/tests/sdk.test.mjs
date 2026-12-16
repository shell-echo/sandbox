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
      capturedReq = { url, headers: init.headers, body: JSON.parse(init.body) };
      return new Response(
        JSON.stringify({
          answer: { type: "answer", sdp: "v=0\r\n" },
          connection_id: "conn-1",
          access_mode: "control",
          recording_mode: "required",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    },
  });

  const session = await viewer.connect();
  assert.equal(session.connectionId, "conn-1");
  assert.equal(session.recordingMode, "required");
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
  const seq2 = viewer.requestResync();
  assert.equal(seq1, 1);
  assert.equal(seq2, 2);
  assert.equal(sent[0].type, "input");
  assert.equal(sent[1].type, "stream.resync");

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
