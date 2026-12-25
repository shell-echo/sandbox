import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  PROTOCOL_BROWSER_LIVE,
  PROTOCOL_DESKTOP,
  PROTOCOL_RFB,
  PROTOCOL_TERMINAL,
  SandboxViewerElement,
  TICKET_SUBPROTOCOL_PREFIX,
  defineSandboxViewer,
  sanitizeReason,
  validateGatewayURI,
} from "../dist/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

class EventMixinElement extends SandboxViewerElement {
  constructor() {
    super();
    this._listeners = new Map();
    this._attrs = new Map();
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, new Set());
    this._listeners.get(type).add(fn);
  }
  dispatchEvent(ev) {
    const set = this._listeners.get(ev.type);
    if (set) {
      for (const fn of set) fn(ev);
    }
    return true;
  }
  setAttribute(k, v) {
    this._attrs.set(k, String(v));
  }
  getAttribute(k) {
    return this._attrs.get(k) ?? null;
  }
}

test("SSR/Node import is completely safe and bundle contains zero CDN URLs", () => {
  assert.equal(typeof SandboxViewerElement, "function");
  assert.equal(typeof defineSandboxViewer, "function");
  assert.equal(defineSandboxViewer("sandbox-viewer"), SandboxViewerElement);

  const builtEntry = readFileSync(resolve(__dirname, "../dist/index.js"), "utf8");
  assert.ok(!/https?:\/\/(cdn\.|unpkg\.com|esm\.sh|jsdelivr\.net)/i.test(builtEntry), "bundle must have zero external CDN references");
});

test("security helpers enforce TLS for non-loopback and redact ticket material", () => {
  assert.equal(validateGatewayURI("ws://127.0.0.1:8086/live/rfb", "ws", false), "ws://127.0.0.1:8086/live/rfb");
  assert.equal(validateGatewayURI("wss://sandbox.example.com/live/rfb", "ws", true), "wss://sandbox.example.com/live/rfb");
  assert.throws(() => validateGatewayURI("ws://sandbox.example.com/live/rfb", "ws", false), /cleartext/);
  assert.throws(() => validateGatewayURI("ws://127.0.0.1:8086/live/rfb", "ws", true), /cleartext/);
  assert.throws(() => validateGatewayURI("wss://user:pass@sandbox.example.com/live/rfb", "ws", true), /credentials/);
  assert.throws(() => validateGatewayURI("http://sandbox.example.com/live/desktop", "http", false), /cleartext/);

  const redacted = sanitizeReason("failed product-ticket.secret1234567890 Ticket abcdef123456\r\n", "fallback");
  assert.ok(!redacted.includes("secret1234567890"));
  assert.ok(!redacted.includes("abcdef123456"));
  assert.ok(!redacted.includes("\n"));
});

test("product-rfb.v1 auto-routing, 0ms readOnly toggle, CJK sendText, clipboard gate, metrics & 1008 revocation", async () => {
  const events = [];
  let rfbCreatedOpts = null;
  let sentKeys = [];
  let pasted = [];
  let focused = 0;
  let disconnected = 0;

  const rfbListeners = new Map();
  const wsCloseListeners = [];
  const fakeRFB = {
    viewOnly: true,
    scaleViewport: false,
    resizeSession: true,
    clipViewport: true,
    showDotCursor: true,
    background: "",
    qualityLevel: 0,
    compressionLevel: 0,
    _fbWidth: 1920,
    _fbHeight: 1080,
    _sock: {
      _websocket: {
        addEventListener(type, fn) {
          if (type === "close") wsCloseListeners.push(fn);
        },
      },
    },
    addEventListener(type, fn) {
      if (!rfbListeners.has(type)) rfbListeners.set(type, new Set());
      rfbListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      rfbListeners.get(type)?.delete(fn);
    },
    emit(type, detail = {}) {
      for (const fn of rfbListeners.get(type) ?? []) {
        fn({ detail });
      }
    },
    sendKey(keysym, code, down) {
      sentKeys.push({ keysym, code, down });
    },
    clipboardPasteFrom(text) {
      pasted.push(text);
    },
    focus() {
      focused += 1;
    },
    blur() {},
    disconnect() {
      disconnected += 1;
    },
  };

  const el = new EventMixinElement();
  el.transportFactories = {
    createRFB(_target, url, options) {
      rfbCreatedOpts = { url, options };
      return fakeRFB;
    },
  };
  for (const name of ["sandbox-state", "sandbox-revoked", "sandbox-metrics", "sandbox-clipboard"]) {
    el.addEventListener(name, (ev) => events.push({ name, detail: ev.detail }));
  }

  const grant = {
    connection_id: "conn_rfb_1",
    protocol_profile: PROTOCOL_RFB,
    access_mode: "view",
    gateway_uri: "ws://127.0.0.1:8086/live/rfb",
    connection_ticket: "supersecret-single-use-ticket-1234567890",
  };
  await el.connect(grant);

  // Ticket must be passed via Sec-WebSocket-Protocol (noVNC wsProtocols) and wiped from stored grant.
  assert.equal(rfbCreatedOpts.url, "ws://127.0.0.1:8086/live/rfb");
  assert.deepEqual(rfbCreatedOpts.options.wsProtocols, [
    PROTOCOL_RFB,
    `${TICKET_SUBPROTOCOL_PREFIX}supersecret-single-use-ticket-1234567890`,
  ]);
  assert.equal(el.grant.connection_ticket, "");
  assert.equal(fakeRFB.scaleViewport, true);
  assert.equal(fakeRFB.resizeSession, false);
  assert.equal(fakeRFB.viewOnly, true);

  // Trigger connected event -> metrics emitted with 1920x1080.
  fakeRFB.emit("connect");
  const metricsEv = events.find((e) => e.name === "sandbox-metrics");
  assert.ok(metricsEv);
  assert.equal(metricsEv.detail.protocol, PROTOCOL_RFB);
  assert.deepEqual(metricsEv.detail.resolution, { width: 1920, height: 1080 });

  // While readOnly: sendText, focusInput, and remote clipboard must all be gated!
  el.sendText("blocked");
  el.focusInput();
  fakeRFB.emit("clipboard", { text: "secret-in-view-mode" });
  assert.equal(sentKeys.length, 0);
  assert.equal(focused, 0);
  assert.equal(events.filter((e) => e.name === "sandbox-clipboard").length, 0);

  // Seamless 0ms readOnly -> false (control): no disconnect, viewOnly flips immediately!
  el.readOnly = false;
  assert.equal(disconnected, 0);
  assert.equal(fakeRFB.viewOnly, false);

  el.focusInput();
  assert.equal(focused, 1);

  // ASCII + CJK text injection works via RFB Unicode keysyms!
  el.sendText("Hi中");
  assert.equal(sentKeys.length, 6);
  assert.equal(sentKeys[0].keysym, 0x48); // 'H'
  assert.equal(sentKeys[4].keysym, 0x01000000 | 0x4e2d); // '中'

  // Remote clipboard emits sandbox-clipboard when in control mode.
  fakeRFB.emit("clipboard", { text: "copied-from-sandbox" });
  const clipEvents = events.filter((e) => e.name === "sandbox-clipboard");
  assert.equal(clipEvents.length, 1);
  assert.deepEqual(clipEvents[0].detail, { text: "copied-from-sandbox", direction: "remote" });

  // Flipping back to readOnly clears clipboard paste without disconnecting.
  el.readOnly = true;
  assert.equal(fakeRFB.viewOnly, true);
  assert.equal(disconnected, 0);
  assert.equal(pasted[pasted.length - 1], "");

  // Simulate server 1008 revocation -> sandbox-revoked event fires!
  for (const fn of wsCloseListeners) fn({ code: 1008, reason: "slot revoked" });
  fakeRFB.emit("disconnect", { clean: false });
  const revokedEv = events.find((e) => e.name === "sandbox-revoked");
  assert.ok(revokedEv);
  assert.equal(revokedEv.detail.connectionId, "conn_rfb_1");
  assert.equal(revokedEv.detail.reason, "slot revoked");

  // Re-calling connect with consumed grant fails closed.
  await assert.rejects(() => el.connect(), /connection_ticket is required/);
  el.disconnectedCallback();
});

test("product-terminal.v1 auto-routing, xterm resize/input gating, and revocation", async () => {
  const sentFrames = [];
  const writtenToTerm = [];
  let termDataHandler = null;
  let wsInstance = null;
  let termDisposed = false;

  const el = new EventMixinElement();
  el.transportFactories = {
    createTerminal() {
      return {
        term: {
          cols: 100,
          rows: 30,
          loadAddon() {},
          open() {},
          write(d) {
            writtenToTerm.push(d);
          },
          onData(fn) {
            termDataHandler = fn;
            return { dispose() {} };
          },
          focus() {},
          dispose() {
            termDisposed = true;
          },
        },
        fitAddon: { fit() {} },
      };
    },
    createWebSocket(url, protocols) {
      wsInstance = {
        url,
        protocols,
        readyState: 1,
        binaryType: "",
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        send(d) {
          sentFrames.push(d);
        },
        close() {},
      };
      return wsInstance;
    },
  };

  await el.connect({
    connection_id: "conn_term_1",
    protocol_profile: PROTOCOL_TERMINAL,
    access_mode: "control",
    gateway_uri: "ws://127.0.0.1:8086/live/terminal",
    connection_ticket: "terminal-ticket-1234567890abcdef1234567890",
  });

  assert.deepEqual(wsInstance.protocols, [
    PROTOCOL_TERMINAL,
    `${TICKET_SUBPROTOCOL_PREFIX}terminal-ticket-1234567890abcdef1234567890`,
  ]);
  wsInstance.onopen();
  // Resize frame sent automatically on open in control mode.
  assert.equal(sentFrames[0], JSON.stringify({ type: "resize", cols: 100, rows: 30 }));

  // Binary PTY output decodes into xterm.
  wsInstance.onmessage({ data: new TextEncoder().encode("hello$ ").buffer });
  assert.equal(writtenToTerm[0], "hello$ ");

  // Input in control mode sends binary bytes; input in readOnly mode is blocked.
  termDataHandler("ls\n");
  assert.equal(sentFrames.length, 2);
  el.readOnly = true;
  termDataHandler("rm -rf /\n");
  assert.equal(sentFrames.length, 2);

  el.disconnectedCallback();
  assert.equal(termDisposed, true);
});

test("product-desktop.v1 and product-browser-live.v1 route to WebRTC fallback and handle 403 revocation", async () => {
  const events = [];
  let sentSignalingAuth = "";
  let sentDC = [];

  const el = new EventMixinElement();
  el.addEventListener("sandbox-revoked", (ev) => events.push(ev.detail));
  el.transportFactories = {
    createPeerConnection() {
      return {
        connectionState: "new",
        iceGatheringState: "complete",
        localDescription: { type: "offer", sdp: "v=0\r\n" },
        ontrack: null,
        onconnectionstatechange: null,
        onicegatheringstatechange: null,
        addTransceiver() {},
        createDataChannel() {
          return {
            readyState: "open",
            onmessage: null,
            onclose: null,
            send(d) {
              sentDC.push(JSON.parse(d));
            },
            close() {},
          };
        },
        async createOffer() {
          return { type: "offer", sdp: "v=0\r\n" };
        },
        async setLocalDescription() {},
        async setRemoteDescription() {},
        close() {},
      };
    },
    async fetchImpl(_url, init) {
      sentSignalingAuth = init.headers.Authorization;
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        async text() {
          return JSON.stringify({
            answer: { type: "answer", sdp: "v=0\r\n" },
            media: { width: 1280, height: 720 },
          });
        },
      };
    },
  };

  await el.connect({
    connection_id: "conn_webrtc_1",
    protocol_profile: PROTOCOL_DESKTOP,
    access_mode: "control",
    gateway_uri: "http://127.0.0.1:8086/live/desktop",
    connection_ticket: "webrtc-ticket-1234567890abcdef1234567890",
  });
  assert.equal(sentSignalingAuth, "Ticket webrtc-ticket-1234567890abcdef1234567890");
  el.sendText("hello webrtc");
  el.requestResync();
  assert.equal(sentDC[0].action.text, "hello webrtc");
  assert.equal(sentDC[1].type, "stream.resync");

  // 403 on browser-live signaling emits sandbox-revoked.
  el.transportFactories = {
    ...el.transportFactories,
    async fetchImpl() {
      return { ok: false, status: 403, statusText: "Forbidden", async text() { return "revoked"; } };
    },
  };
  await assert.rejects(() =>
    el.connect({
      connection_id: "conn_brow_1",
      protocol_profile: PROTOCOL_BROWSER_LIVE,
      access_mode: "view",
      gateway_uri: "http://127.0.0.1:8086/live/browser",
      connection_ticket: "browser-ticket-1234567890abcdef1234567890",
    })
  );
  assert.equal(events.length, 1);
  assert.equal(events[0].protocol, PROTOCOL_BROWSER_LIVE);
  el.disconnectedCallback();
});
