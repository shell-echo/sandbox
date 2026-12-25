import { sanitizeReason } from "./security.js";
import {
  BROWSER_CONTROL_CHANNEL,
  DESKTOP_CONTROL_CHANNEL,
  PROTOCOL_DESKTOP,
  type ActiveDriver,
  type DataChannelLike,
  type DriverCallbacks,
  type PeerConnectionLike,
  type ViewerProtocol,
  type ViewerTheme,
  type ViewerTransportFactories,
} from "./types.js";

const ICE_GATHER_TIMEOUT_MS = 5000;
const METRICS_POLL_MS = 5000;

export interface WebRTCDriverOptions {
  videoElement: HTMLVideoElement;
  protocol: typeof PROTOCOL_DESKTOP | "product-browser-live.v1";
  gatewayURI: string;
  ticket: string;
  readOnly: boolean;
  factories?: ViewerTransportFactories;
  callbacks: DriverCallbacks;
}

function waitForIceGathering(pc: PeerConnectionLike, timeoutMs: number): Promise<void> {
  if (pc.iceGatheringState === "complete") {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      pc.onicegatheringstatechange = null;
      resolve();
    }, timeoutMs);
    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === "complete") {
        clearTimeout(timer);
        pc.onicegatheringstatechange = null;
        resolve();
      }
    };
  });
}

export async function createWebRTCDriver(opts: WebRTCDriverOptions): Promise<ActiveDriver> {
  let readOnly = opts.readOnly;
  let disposed = false;
  let sequence = 0;
  let pc: PeerConnectionLike | null = null;
  let dc: DataChannelLike | null = null;
  let metricsTimer: ReturnType<typeof setInterval> | null = null;
  const abortController = new AbortController();
  const cleanupListeners: Array<() => void> = [];

  opts.callbacks.onState("connecting");

  const pcFactory =
    opts.factories?.createPeerConnection ??
    ((cfg: { iceServers?: unknown[] }): PeerConnectionLike => {
      const Ctor = (globalThis as unknown as { RTCPeerConnection?: new (c: unknown) => PeerConnectionLike })
        .RTCPeerConnection;
      if (!Ctor) {
        throw new Error("RTCPeerConnection is not available in this runtime");
      }
      return new Ctor(cfg);
    });
  const fetchFn = opts.factories?.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));

  const sendControl = (action: Record<string, unknown>): void => {
    if (disposed || readOnly || !dc || dc.readyState !== "open") {
      return;
    }
    sequence += 1;
    try {
      dc.send(JSON.stringify({ type: "input", sequence, action }));
    } catch {
      // ignore transient channel errors
    }
  };

  try {
    pc = pcFactory({});
    pc.addTransceiver("video", { direction: "recvonly" });

    if (!readOnly) {
      const label = opts.protocol === PROTOCOL_DESKTOP ? DESKTOP_CONTROL_CHANNEL : BROWSER_CONTROL_CHANNEL;
      dc = pc.createDataChannel(label, { ordered: true });
    }

    pc.ontrack = (event) => {
      if (disposed) {
        return;
      }
      let stream = event.streams?.[0];
      if (!stream && event.track) {
        const MediaStreamCtor = (globalThis as unknown as { MediaStream?: new (tracks: unknown[]) => unknown })
          .MediaStream;
        if (MediaStreamCtor) {
          stream = new MediaStreamCtor([event.track]);
        }
      }
      if (stream) {
        opts.videoElement.srcObject = stream as MediaProvider;
        opts.videoElement.autoplay = true;
        opts.videoElement.playsInline = true;
        opts.videoElement.muted = true;
        try {
          const p = opts.videoElement.play?.();
          if (p && typeof p.catch === "function") {
            p.catch(() => {});
          }
        } catch {
          // autoplay policy fallback
        }
      }
    };

    pc.onconnectionstatechange = () => {
      if (disposed || !pc) {
        return;
      }
      const st = pc.connectionState;
      if (st === "connected") {
        opts.callbacks.onState("connected");
      } else if (st === "failed" || st === "closed" || st === "disconnected") {
        opts.callbacks.onState("disconnected", `webrtc ${st}`, "network");
      }
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await waitForIceGathering(pc, ICE_GATHER_TIMEOUT_MS);

    const localDesc = pc.localDescription ?? offer;
    const payload =
      opts.protocol === PROTOCOL_DESKTOP
        ? {
            offer: { type: localDesc.type, sdp: localDesc.sdp },
            media: { video_codec: "video/VP8", width: 1280, height: 720, max_fps: 30, max_video_bitrate_kbps: 1800 },
            control_data_channel: !readOnly,
          }
        : {
            offer: { type: localDesc.type, sdp: localDesc.sdp },
            video: { codec: "video/VP8", width: 1280, height: 720, max_fps: 30, max_bitrate_kbps: 1800 },
            control_data_channel: !readOnly,
          };

    const resp = await fetchFn(opts.gatewayURI, {
      method: "POST",
      headers: {
        Authorization: `Ticket ${opts.ticket}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
      redirect: "error",
      signal: abortController.signal,
    });

    const rawText = await resp.text();
    if (!resp.ok) {
      if (resp.status === 401 || resp.status === 403) {
        const reason = `HTTP ${resp.status}: access denied or session revoked`;
        opts.callbacks.onState("revoked", reason, "revoked");
        opts.callbacks.onRevoked(reason);
      } else {
        opts.callbacks.onState("failed", `HTTP ${resp.status}`, "unavailable");
      }
      throw new Error(sanitizeReason(rawText, `HTTP ${resp.status}`));
    }

    const answerDoc = JSON.parse(rawText) as {
      answer?: { type?: string; sdp?: string };
      media?: { width?: number; height?: number };
      video?: { width?: number; height?: number };
    };
    if (!answerDoc?.answer?.type || typeof answerDoc.answer.sdp !== "string") {
      throw new Error("Invalid WebRTC signaling answer");
    }
    await pc.setRemoteDescription({ type: answerDoc.answer.type, sdp: answerDoc.answer.sdp });
    opts.callbacks.onState("connected");

    const emitMetrics = async (): Promise<void> => {
      if (disposed || !pc) {
        return;
      }
      let rttMs: number | null = null;
      if (typeof pc.getStats === "function") {
        try {
          const stats = await pc.getStats();
          for (const [, report] of stats) {
            if (report.type === "candidate-pair" && report.state === "succeeded" && typeof report.currentRoundTripTime === "number") {
              rttMs = Math.round(report.currentRoundTripTime * 1000);
              break;
            }
          }
        } catch {
          // ignore stats errors
        }
      }
      const dims = opts.protocol === PROTOCOL_DESKTOP ? answerDoc.media : answerDoc.video;
      const w = opts.videoElement.videoWidth || dims?.width || 0;
      const h = opts.videoElement.videoHeight || dims?.height || 0;
      opts.callbacks.onMetrics({
        protocol: opts.protocol as ViewerProtocol,
        resolution: w > 0 && h > 0 ? { width: w, height: h } : null,
        rttMs,
      });
    };
    void emitMetrics();
    metricsTimer = setInterval(() => {
      void emitMetrics();
    }, METRICS_POLL_MS);

    // Wire minimal pointer / wheel / keyboard forwarding on <video> when !readOnly.
    if (typeof opts.videoElement.addEventListener === "function") {
      const mapCoords = (ev: MouseEvent): { x: number; y: number } | null => {
        const rect = opts.videoElement.getBoundingClientRect();
        if (!rect || rect.width <= 0 || rect.height <= 0) {
          return null;
        }
        const vw = opts.videoElement.videoWidth || Math.round(rect.width);
        const vh = opts.videoElement.videoHeight || Math.round(rect.height);
        return {
          x: Math.max(0, Math.min(vw, Math.round(((ev.clientX - rect.left) / rect.width) * vw))),
          y: Math.max(0, Math.min(vh, Math.round(((ev.clientY - rect.top) / rect.height) * vh))),
        };
      };
      const onPointerDown = (ev: MouseEvent): void => {
        const pt = mapCoords(ev);
        if (pt) {
          sendControl({ kind: "pointer", event: "down", x: pt.x, y: pt.y, button: ev.button, coordinate_space: "video" });
        }
      };
      const onPointerUp = (ev: MouseEvent): void => {
        const pt = mapCoords(ev);
        if (pt) {
          sendControl({ kind: "pointer", event: "up", x: pt.x, y: pt.y, button: ev.button, coordinate_space: "video" });
        }
      };
      const onWheel = (ev: WheelEvent): void => {
        if (readOnly) {
          return;
        }
        ev.preventDefault();
        const pt = mapCoords(ev);
        sendControl({
          kind: "wheel",
          event: "wheel",
          x: pt?.x,
          y: pt?.y,
          delta_x: Math.round(ev.deltaX),
          delta_y: Math.round(ev.deltaY),
          coordinate_space: "video",
        });
      };
      const onKeyDown = (ev: KeyboardEvent): void => {
        if (readOnly) {
          return;
        }
        ev.preventDefault();
        sendControl({ kind: "keyboard", event: "key_down", key: ev.key });
      };
      const onKeyUp = (ev: KeyboardEvent): void => {
        if (readOnly) {
          return;
        }
        ev.preventDefault();
        sendControl({ kind: "keyboard", event: "key_up", key: ev.key });
      };
      opts.videoElement.addEventListener("mousedown", onPointerDown);
      opts.videoElement.addEventListener("mouseup", onPointerUp);
      opts.videoElement.addEventListener("wheel", onWheel, { passive: false });
      opts.videoElement.addEventListener("keydown", onKeyDown);
      opts.videoElement.addEventListener("keyup", onKeyUp);
      cleanupListeners.push(() => {
        opts.videoElement.removeEventListener("mousedown", onPointerDown);
        opts.videoElement.removeEventListener("mouseup", onPointerUp);
        opts.videoElement.removeEventListener("wheel", onWheel);
        opts.videoElement.removeEventListener("keydown", onKeyDown);
        opts.videoElement.removeEventListener("keyup", onKeyUp);
      });
    }
  } catch (err) {
    if (pc) {
      try {
        pc.close();
      } catch {
        // ignore
      }
      pc = null;
    }
    throw err;
  }

  return {
    protocol: opts.protocol,
    setReadOnly(nextReadOnly: boolean) {
      readOnly = nextReadOnly;
    },
    setTheme(_theme: ViewerTheme) {},
    sendText(text: string) {
      if (disposed || readOnly || !text) {
        return;
      }
      sendControl({ kind: "text", event: "insert_text", text: text.slice(0, 1024) });
    },
    requestResync() {
      if (disposed || !dc || dc.readyState !== "open") {
        return;
      }
      sequence += 1;
      try {
        dc.send(JSON.stringify({ type: "stream.resync", sequence }));
      } catch {
        // ignore
      }
    },
    focusInput() {
      if (!disposed && !readOnly) {
        opts.videoElement.focus?.();
      }
    },
    disconnect() {
      if (disposed) {
        return;
      }
      disposed = true;
      abortController.abort();
      if (metricsTimer) {
        clearInterval(metricsTimer);
        metricsTimer = null;
      }
      for (const fn of cleanupListeners.splice(0)) {
        fn();
      }
      if (dc) {
        try {
          dc.close();
        } catch {
          // ignore
        }
        dc = null;
      }
      if (pc) {
        try {
          pc.close();
        } catch {
          // ignore
        }
        pc = null;
      }
      opts.videoElement.srcObject = null;
    },
  };
}
