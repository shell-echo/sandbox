(function () {
  "use strict";

  var MAX_RX_BUFFER = 32 * 1024 * 1024;
  var MAX_FB_DIM = 8192;
  var MAX_NAME_LEN = 4096;
  var MAX_CUT_TEXT = 1024 * 1024;

  var ENC_RAW = 0;
  var ENC_COPYRECT = 1;
  var ENC_DESKTOP_SIZE = -223;

  var SPECIAL_KEYSYMS = {
    Backspace: 0xff08,
    Tab: 0xff09,
    Enter: 0xff0d,
    Escape: 0xff1b,
    Delete: 0xffff,
    Home: 0xff50,
    ArrowLeft: 0xff51,
    ArrowUp: 0xff52,
    ArrowRight: 0xff53,
    ArrowDown: 0xff54,
    PageUp: 0xff55,
    PageDown: 0xff56,
    End: 0xff57,
    Insert: 0xff63,
    F1: 0xffbe,
    F2: 0xffbf,
    F3: 0xffc0,
    F4: 0xffc1,
    F5: 0xffc2,
    F6: 0xffc3,
    F7: 0xffc4,
    F8: 0xffc5,
    F9: 0xffc6,
    F10: 0xffc7,
    F11: 0xffc8,
    F12: 0xffc9,
    Shift: 0xffe1,
    Control: 0xffe3,
    Meta: 0xffe7,
    Alt: 0xffe9,
    CapsLock: 0xffe5
  };

  function domKeyToKeysym(ev) {
    var key = ev.key;
    if (!key || key === "Unidentified" || key === "Dead") return 0;
    if (key === "Shift") return ev.location === 2 ? 0xffe2 : 0xffe1;
    if (key === "Control") return ev.location === 2 ? 0xffe4 : 0xffe3;
    if (key === "Alt") return ev.location === 2 ? 0xffea : 0xffe9;
    if (key === "Meta") return ev.location === 2 ? 0xffe8 : 0xffe7;
    if (Object.prototype.hasOwnProperty.call(SPECIAL_KEYSYMS, key)) {
      return SPECIAL_KEYSYMS[key];
    }
    var cp = key.codePointAt(0);
    if (cp === undefined) return 0;
    if (Array.from(key).length !== 1) return 0;
    if (cp >= 0x20 && cp <= 0x7e) return cp;
    if (cp >= 0xa0 && cp <= 0xff) return cp;
    if (cp >= 0x100 && cp <= 0x10ffff) return 0x01000000 | cp;
    return 0;
  }

  function domButtonsToRFB(buttons) {
    var mask = 0;
    if (buttons & 1) mask |= 1; // left
    if (buttons & 4) mask |= 2; // middle
    if (buttons & 2) mask |= 4; // right
    return mask;
  }

  function createRFBClient(opts) {
    var ws = opts.ws;
    var canvas = opts.canvas;
    var onStatus = opts.onStatus || function () {};
    var onReady = opts.onReady || function () {};
    var onError = opts.onError || function () {};

    var ctx2d = canvas.getContext("2d");
    var asciiEnc = new TextEncoder();
    var utf8Dec = new TextDecoder();

    var rxBuf = new Uint8Array(65536);
    var rxRead = 0;
    var rxWrite = 0;

    // Separate connection readiness (handshakeDone) from incremental parser state (M1).
    var handshakeDone = false;
    var failed = false;
    var destroyed = false;

    var state = "version";
    var secTypesCount = 0;
    var fbWidth = 0;
    var fbHeight = 0;
    var serverNameLen = 0;
    var rectsRemaining = 0;
    var curRect = null;
    var colourEntriesRemaining = 0;
    var cutTextRemaining = 0;
    var needFullRefresh = false;
    var updateScheduled = false;
    var rafId = 0;

    var controlEnabled = Boolean(opts.controlEnabled);
    // Track held keys by physical event.code so modifier changes before keyup
    // still release the exact pressed keysym (M5).
    var pressedByCode = new Map();
    var pressedKeys = new Set();
    var activePointerId = null;
    var lastButtons = 0;
    var lastX = 0;
    var lastY = 0;

    function available() {
      return rxWrite - rxRead;
    }

    function ensureCapacity(extra) {
      var avail = available();
      if (avail + extra > MAX_RX_BUFFER) {
        throw new Error("RFB receive buffer limit exceeded");
      }
      if (rxBuf.length - rxWrite >= extra) return;
      if (rxRead > 0 && rxBuf.length - avail >= extra) {
        rxBuf.copyWithin(0, rxRead, rxWrite);
        rxWrite = avail;
        rxRead = 0;
        return;
      }
      var nextCap = rxBuf.length;
      while (nextCap < avail + extra) {
        nextCap = Math.min(MAX_RX_BUFFER, nextCap * 2);
      }
      var grown = new Uint8Array(nextCap);
      grown.set(rxBuf.subarray(rxRead, rxWrite), 0);
      rxBuf = grown;
      rxWrite = avail;
      rxRead = 0;
    }

    function pushBytes(chunk) {
      if (!chunk || chunk.byteLength === 0) return;
      var src = new Uint8Array(chunk);
      ensureCapacity(src.length);
      rxBuf.set(src, rxWrite);
      rxWrite += src.length;
    }

    function take(n) {
      var slice = rxBuf.subarray(rxRead, rxRead + n);
      rxRead += n;
      if (rxRead === rxWrite) {
        rxRead = 0;
        rxWrite = 0;
      }
      return slice;
    }

    function readU16(arr, off) {
      return ((arr[off] << 8) | arr[off + 1]) >>> 0;
    }

    function readU32(arr, off) {
      return (((arr[off] << 24) >>> 0) | (arr[off + 1] << 16) | (arr[off + 2] << 8) | arr[off + 3]) >>> 0;
    }

    function readI32(arr, off) {
      return (arr[off] << 24) | (arr[off + 1] << 16) | (arr[off + 2] << 8) | arr[off + 3];
    }

    function wsSend(bytes) {
      if (destroyed || failed || !ws || ws.readyState !== 1) return;
      ws.send(bytes);
    }

    function canSendInput() {
      return controlEnabled && handshakeDone && !failed && !destroyed;
    }

    function sendSetPixelFormatRGBX() {
      var msg = new Uint8Array(20);
      msg[0] = 0; // SetPixelFormat
      msg[4] = 32; // bits-per-pixel
      msg[5] = 24; // depth
      msg[6] = 0; // little-endian (R@0, G@1, B@2, pad@3 matches Canvas ImageData)
      msg[7] = 1; // true-colour
      msg[9] = 255; // red-max = 255
      msg[11] = 255; // green-max = 255
      msg[13] = 255; // blue-max = 255
      msg[14] = 0; // red-shift
      msg[15] = 8; // green-shift
      msg[16] = 16; // blue-shift
      wsSend(msg);
    }

    function sendSetEncodings() {
      var encs = [ENC_COPYRECT, ENC_RAW, ENC_DESKTOP_SIZE];
      var msg = new Uint8Array(4 + encs.length * 4);
      var dv = new DataView(msg.buffer);
      msg[0] = 2; // SetEncodings
      dv.setUint16(2, encs.length, false);
      for (var i = 0; i < encs.length; i++) {
        dv.setInt32(4 + i * 4, encs[i], false);
      }
      wsSend(msg);
    }

    function sendFramebufferUpdateRequest(incremental) {
      if (destroyed || failed || fbWidth <= 0 || fbHeight <= 0) return;
      var msg = new Uint8Array(10);
      var dv = new DataView(msg.buffer);
      msg[0] = 3; // FramebufferUpdateRequest
      msg[1] = incremental ? 1 : 0;
      dv.setUint16(2, 0, false);
      dv.setUint16(4, 0, false);
      dv.setUint16(6, fbWidth, false);
      dv.setUint16(8, fbHeight, false);
      wsSend(msg);
    }

    function scheduleNextUpdate() {
      if (destroyed || failed || updateScheduled) return;
      updateScheduled = true;
      rafId = window.requestAnimationFrame(function () {
        updateScheduled = false;
        if (destroyed || failed) return;
        var incremental = !needFullRefresh;
        needFullRefresh = false;
        sendFramebufferUpdateRequest(incremental);
      });
    }

    function sendKeyEvent(down, keysym) {
      if (!keysym) return;
      var msg = new Uint8Array(8);
      var dv = new DataView(msg.buffer);
      msg[0] = 4; // KeyEvent
      msg[1] = down ? 1 : 0;
      dv.setUint32(4, keysym >>> 0, false);
      wsSend(msg);
    }

    function sendPointerEvent(mask, x, y) {
      // Strictly 6-byte RFC 6143 PointerEvent; never set ExtendedMouseButtons bit 7.
      var safeMask = mask & 0x7f;
      var cx = Math.max(0, Math.min(Math.max(0, fbWidth - 1), x | 0));
      var cy = Math.max(0, Math.min(Math.max(0, fbHeight - 1), y | 0));
      lastX = cx;
      lastY = cy;
      var msg = new Uint8Array(6);
      var dv = new DataView(msg.buffer);
      msg[0] = 5; // PointerEvent
      msg[1] = safeMask;
      dv.setUint16(2, cx, false);
      dv.setUint16(4, cy, false);
      wsSend(msg);
    }

    function releasePointerCaptureSafe() {
      if (activePointerId !== null && typeof canvas.releasePointerCapture === "function") {
        try { canvas.releasePointerCapture(activePointerId); } catch (_ignored) {}
      }
      activePointerId = null;
    }

    function releaseAllHeldInputs() {
      if (pressedKeys.size > 0) {
        pressedKeys.forEach(function (ks) {
          sendKeyEvent(false, ks);
        });
        pressedKeys.clear();
      }
      pressedByCode.clear();
      releasePointerCaptureSafe();
      if (lastButtons !== 0) {
        lastButtons = 0;
        sendPointerEvent(0, lastX, lastY);
      }
    }

    function pointerCoords(ev) {
      var rect = canvas.getBoundingClientRect();
      if (!rect.width || !rect.height || !fbWidth || !fbHeight) {
        return { x: 0, y: 0 };
      }
      var x = Math.round(((ev.clientX - rect.left) * fbWidth) / rect.width);
      var y = Math.round(((ev.clientY - rect.top) * fbHeight) / rect.height);
      return {
        x: Math.max(0, Math.min(fbWidth - 1, x)),
        y: Math.max(0, Math.min(fbHeight - 1, y))
      };
    }

    function onPointerMove(ev) {
      if (!canSendInput()) return;
      var pt = pointerCoords(ev);
      var mask = domButtonsToRFB(ev.buttons);
      lastButtons = mask;
      sendPointerEvent(mask, pt.x, pt.y);
    }

    function onPointerDown(ev) {
      if (!canSendInput()) return;
      ev.preventDefault();
      canvas.focus();
      if (typeof canvas.setPointerCapture === "function" && ev.pointerId !== undefined) {
        try {
          canvas.setPointerCapture(ev.pointerId);
          activePointerId = ev.pointerId;
        } catch (_ignored) {}
      }
      var pt = pointerCoords(ev);
      var mask = domButtonsToRFB(ev.buttons);
      lastButtons = mask;
      sendPointerEvent(mask, pt.x, pt.y);
    }

    function onPointerUp(ev) {
      if (!canSendInput()) return;
      ev.preventDefault();
      var pt = pointerCoords(ev);
      var mask = domButtonsToRFB(ev.buttons);
      lastButtons = mask;
      sendPointerEvent(mask, pt.x, pt.y);
      if (mask === 0 && activePointerId === ev.pointerId) {
        releasePointerCaptureSafe();
      }
    }

    function onPointerCancel() {
      releasePointerCaptureSafe();
      if (lastButtons !== 0 && handshakeDone && !failed && !destroyed) {
        lastButtons = 0;
        sendPointerEvent(0, lastX, lastY);
      }
    }

    function onWheel(ev) {
      if (!canSendInput()) return;
      ev.preventDefault();
      var pt = pointerCoords(ev);
      var wheelBit = ev.deltaY < 0 ? 8 : (ev.deltaY > 0 ? 16 : 0);
      if (!wheelBit) return;
      sendPointerEvent(lastButtons | wheelBit, pt.x, pt.y);
      sendPointerEvent(lastButtons, pt.x, pt.y);
    }

    function onContextMenu(ev) {
      if (canSendInput()) {
        ev.preventDefault();
      }
    }

    function onKeyDown(ev) {
      if (!canSendInput()) return;
      // L2: Documented local escape hatch (Ctrl+Alt+Escape) blurs canvas without
      // forwarding to remote desktop so keyboard users are never trapped.
      if (ev.key === "Escape" && ev.ctrlKey && ev.altKey) {
        ev.preventDefault();
        ev.stopPropagation();
        releaseAllHeldInputs();
        canvas.blur();
        return;
      }
      var ks = domKeyToKeysym(ev);
      if (!ks) return;
      ev.preventDefault();
      ev.stopPropagation();
      if (ev.code) {
        pressedByCode.set(ev.code, ks);
      }
      pressedKeys.add(ks);
      sendKeyEvent(true, ks);
    }

    function onKeyUp(ev) {
      if (!canSendInput()) return;
      var ks = 0;
      if (ev.code && pressedByCode.has(ev.code)) {
        ks = pressedByCode.get(ev.code);
        pressedByCode.delete(ev.code);
      } else {
        ks = domKeyToKeysym(ev);
      }
      if (!ks) return;
      ev.preventDefault();
      ev.stopPropagation();
      pressedKeys.delete(ks);
      sendKeyEvent(false, ks);
    }

    function onBlur() {
      releaseAllHeldInputs();
    }

    canvas.addEventListener("pointermove", onPointerMove);
    canvas.addEventListener("pointerdown", onPointerDown);
    canvas.addEventListener("pointerup", onPointerUp);
    canvas.addEventListener("pointercancel", onPointerCancel);
    canvas.addEventListener("wheel", onWheel, { passive: false });
    canvas.addEventListener("contextmenu", onContextMenu);
    canvas.addEventListener("keydown", onKeyDown);
    canvas.addEventListener("keyup", onKeyUp);
    canvas.addEventListener("blur", onBlur);

    function failProtocol(message) {
      if (destroyed || failed) return;
      // M2/M3: Release held inputs before marking failed, enter terminal failure
      // state, and close WebSocket with a permitted browser code (4002).
      releaseAllHeldInputs();
      failed = true;
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
      onError(message);
      try { ws.close(4002, "rfb protocol error"); } catch (_ignored) {
        try { ws.close(); } catch (_ignored2) {}
      }
    }

    function finishRect() {
      curRect = null;
      rectsRemaining--;
      if (rectsRemaining === 0) {
        state = "ready";
        scheduleNextUpdate();
      } else {
        state = "fbu_rect_hdr";
      }
    }

    function process() {
      while (!destroyed && !failed) {
        if (state === "version") {
          if (available() < 12) return;
          var ver = utf8Dec.decode(take(12));
          if (ver !== "RFB 003.008\n") {
            failProtocol("Unsupported RFB server version");
            return;
          }
          wsSend(asciiEnc.encode("RFB 003.008\n"));
          state = "sec_types_len";
          continue;
        }

        if (state === "sec_types_len") {
          if (available() < 1) return;
          secTypesCount = take(1)[0];
          if (secTypesCount < 1 || secTypesCount > 32) {
            failProtocol("Invalid RFB security type count");
            return;
          }
          state = "sec_types";
          continue;
        }

        if (state === "sec_types") {
          if (available() < secTypesCount) return;
          var types = take(secTypesCount);
          var hasNone = false;
          for (var i = 0; i < types.length; i++) {
            if (types[i] === 1) {
              hasNone = true;
              break;
            }
          }
          if (!hasNone) {
            failProtocol("RFB server did not offer SecurityType None");
            return;
          }
          wsSend(new Uint8Array([1]));
          state = "sec_result";
          continue;
        }

        if (state === "sec_result") {
          if (available() < 4) return;
          var res = readU32(take(4), 0);
          if (res !== 0) {
            failProtocol("RFB security handshake rejected");
            return;
          }
          wsSend(new Uint8Array([1])); // ClientInit shared=1
          state = "server_init_hdr";
          continue;
        }

        if (state === "server_init_hdr") {
          if (available() < 24) return;
          var hdr = take(24);
          fbWidth = readU16(hdr, 0);
          fbHeight = readU16(hdr, 2);
          serverNameLen = readU32(hdr, 20);
          if (fbWidth < 1 || fbHeight < 1 || fbWidth > MAX_FB_DIM || fbHeight > MAX_FB_DIM || serverNameLen > MAX_NAME_LEN) {
            failProtocol("RFB ServerInit geometry out of bounds");
            return;
          }
          state = "server_init_name";
          continue;
        }

        if (state === "server_init_name") {
          if (available() < serverNameLen) return;
          var nameStr = serverNameLen > 0 ? utf8Dec.decode(take(serverNameLen)) : "desktop";
          canvas.width = fbWidth;
          canvas.height = fbHeight;
          sendSetPixelFormatRGBX();
          sendSetEncodings();
          handshakeDone = true;
          state = "ready";
          onReady({ width: fbWidth, height: fbHeight, name: nameStr });
          onStatus("RFB 3.8 connected (" + fbWidth + "x" + fbHeight + ")");
          sendFramebufferUpdateRequest(false);
          continue;
        }

        if (state === "ready") {
          if (available() < 1) return;
          var msgType = take(1)[0];
          if (msgType === 0) {
            state = "fbu_hdr";
            continue;
          }
          if (msgType === 1) {
            state = "cmap_hdr";
            continue;
          }
          if (msgType === 2) {
            continue; // Bell
          }
          if (msgType === 3) {
            state = "cut_hdr";
            continue;
          }
          failProtocol("Unsupported RFB server message type " + msgType);
          return;
        }

        if (state === "fbu_hdr") {
          if (available() < 3) return;
          var fbu = take(3);
          rectsRemaining = readU16(fbu, 1);
          if (rectsRemaining === 0) {
            state = "ready";
            scheduleNextUpdate();
          } else {
            state = "fbu_rect_hdr";
          }
          continue;
        }

        if (state === "fbu_rect_hdr") {
          if (available() < 12) return;
          var rh = take(12);
          curRect = {
            x: readU16(rh, 0),
            y: readU16(rh, 2),
            w: readU16(rh, 4),
            h: readU16(rh, 6),
            enc: readI32(rh, 8),
            rowsDone: 0,
            rowImg: null
          };
          if (curRect.enc === ENC_DESKTOP_SIZE) {
            // L1: RFC 6143 §7.8.2 requires DesktopSize to be the last rectangle.
            if (rectsRemaining !== 1) {
              failProtocol("DesktopSize pseudo-encoding must be final rectangle");
              return;
            }
            if (curRect.w < 1 || curRect.h < 1 || curRect.w > MAX_FB_DIM || curRect.h > MAX_FB_DIM) {
              failProtocol("Invalid DesktopSize dimensions");
              return;
            }
            fbWidth = curRect.w;
            fbHeight = curRect.h;
            canvas.width = fbWidth;
            canvas.height = fbHeight;
            needFullRefresh = true;
            onStatus("Desktop resized (" + fbWidth + "x" + fbHeight + ")");
            finishRect();
            continue;
          }
          if (curRect.enc === ENC_RAW) {
            if (curRect.x + curRect.w > fbWidth || curRect.y + curRect.h > fbHeight) {
              failProtocol("Raw rectangle out of framebuffer bounds");
              return;
            }
            if (curRect.w === 0 || curRect.h === 0) {
              finishRect();
              continue;
            }
            curRect.rowImg = ctx2d.createImageData(curRect.w, 1);
            state = "fbu_rect_raw";
            continue;
          }
          if (curRect.enc === ENC_COPYRECT) {
            if (curRect.x + curRect.w > fbWidth || curRect.y + curRect.h > fbHeight) {
              failProtocol("CopyRect rectangle out of framebuffer bounds");
              return;
            }
            state = "fbu_rect_copy";
            continue;
          }
          failProtocol("Unsupported RFB rectangle encoding " + curRect.enc);
          return;
        }

        if (state === "fbu_rect_raw") {
          // M4: Stream Raw rectangles row-by-row so even 8192x8192 frames never
          // exceed MAX_RX_BUFFER (each scanline is at most 32 KiB).
          var rowBytes = curRect.w * 4;
          while (curRect.rowsDone < curRect.h && available() >= rowBytes) {
            var rawRow = take(rowBytes);
            var dst = curRect.rowImg.data;
            dst.set(rawRow);
            for (var p = 3; p < dst.length; p += 4) {
              dst[p] = 255;
            }
            ctx2d.putImageData(curRect.rowImg, curRect.x, curRect.y + curRect.rowsDone);
            curRect.rowsDone++;
          }
          if (curRect.rowsDone < curRect.h) {
            return;
          }
          finishRect();
          continue;
        }

        if (state === "fbu_rect_copy") {
          if (available() < 4) return;
          var srcPos = take(4);
          var sx = readU16(srcPos, 0);
          var sy = readU16(srcPos, 2);
          if (sx + curRect.w > fbWidth || sy + curRect.h > fbHeight) {
            failProtocol("CopyRect source out of framebuffer bounds");
            return;
          }
          if (curRect.w > 0 && curRect.h > 0) {
            var copied = ctx2d.getImageData(sx, sy, curRect.w, curRect.h);
            ctx2d.putImageData(copied, curRect.x, curRect.y);
          }
          finishRect();
          continue;
        }

        if (state === "cmap_hdr") {
          if (available() < 5) return;
          var ch = take(5);
          colourEntriesRemaining = readU16(ch, 3) * 6;
          state = "cmap_body";
          continue;
        }

        if (state === "cmap_body") {
          if (available() < colourEntriesRemaining) return;
          take(colourEntriesRemaining);
          state = "ready";
          continue;
        }

        if (state === "cut_hdr") {
          if (available() < 7) return;
          var cth = take(7);
          cutTextRemaining = readU32(cth, 3);
          if (cutTextRemaining > MAX_CUT_TEXT) {
            failProtocol("RFB ServerCutText exceeds limit");
            return;
          }
          state = "cut_body";
          continue;
        }

        if (state === "cut_body") {
          if (available() < cutTextRemaining) return;
          if (cutTextRemaining > 0) take(cutTextRemaining);
          state = "ready";
          continue;
        }

        return;
      }
    }

    return {
      handleBinaryMessage: function (buf) {
        if (destroyed || failed) return;
        try {
          pushBytes(buf);
          process();
        } catch (err) {
          failProtocol(err ? err.message : "RFB parse error");
        }
      },
      setControl: function (enabled) {
        var next = Boolean(enabled);
        if (controlEnabled && !next) {
          releaseAllHeldInputs();
        }
        controlEnabled = next;
        canvas.classList.toggle("rfb-control-active", controlEnabled);
      },
      requestFullRefresh: function () {
        if (handshakeDone && !failed && !destroyed) {
          sendFramebufferUpdateRequest(false);
        }
      },
      destroy: function () {
        if (destroyed) return;
        // M2: Release held inputs BEFORE setting destroyed=true so release
        // frames are transmitted over the live WebSocket before teardown.
        releaseAllHeldInputs();
        destroyed = true;
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        canvas.removeEventListener("pointermove", onPointerMove);
        canvas.removeEventListener("pointerdown", onPointerDown);
        canvas.removeEventListener("pointerup", onPointerUp);
        canvas.removeEventListener("pointercancel", onPointerCancel);
        canvas.removeEventListener("wheel", onWheel);
        canvas.removeEventListener("contextmenu", onContextMenu);
        canvas.removeEventListener("keydown", onKeyDown);
        canvas.removeEventListener("keyup", onKeyUp);
        canvas.removeEventListener("blur", onBlur);
      }
    };
  }

  window.FleetRFB = {
    createClient: createRFBClient
  };
})();
