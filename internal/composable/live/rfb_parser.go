package live

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
)

// RFB 3.8 (RFC 6143) + TigerVNC / noVNC client-to-server message types.
const (
	rfbMsgSetPixelFormat          byte = 0
	rfbMsgSetEncodings            byte = 2
	rfbMsgFramebufferUpdateReq    byte = 3
	rfbMsgKeyEvent                byte = 4
	rfbMsgPointerEvent            byte = 5
	rfbMsgClientCutText           byte = 6
	rfbMsgEnableContinuousUpdates byte = 150
	rfbMsgClientFence             byte = 248
	rfbMsgSetDesktopSize          byte = 251
	rfbMsgXVPClient               byte = 252
	rfbMsgQEMUClient              byte = 255

	rfbQEMUSubExtendedKey byte = 0

	rfbSecurityNone byte = 1

	// TigerVNC / noVNC pseudo-encoding for 7-byte ExtendedMouseButtons PointerEvent.
	// Stripped from SetEncodings so PointerEvent stays strictly RFC 6143 6-byte.
	rfbEncodingExtendedMouseButtons int32 = -316

	rfbMaxSecurityTypes    = 32
	rfbMaxDesktopNameBytes = 4096
	rfbMaxFramebufferDim   = 8192
	rfbMaxEncodings        = 256
	rfbMaxCutTextBytes     = 256 << 10 // 256 KiB
	rfbMaxFencePayload     = 64
	rfbMaxScreens          = 16
	rfbMaxTrackedKeys      = 64
)

var (
	rfbVersion38 = []byte("RFB 003.008\n")

	errRFBProtocolViolation = errors.New("RFB 3.8 protocol or bounds violation")
)

type rfbMessageClass uint8

const (
	rfbClassDisplay rfbMessageClass = iota // Always forwarded (frame requests, pixel format, encodings, sync fence)
	rfbClassInput                          // Gated by ControlLease + ControlFence; dropped in view mode
	rfbClassDrop                           // Parsed to exact boundary and always dropped (SetDesktopSize, xvp)
)

type rfbClientMessage struct {
	Type    byte
	SubType byte
	Class   rfbMessageClass
	Raw     []byte
}

// readRFBClientMessage incrementally parses exactly ONE RFB 3.8 client-to-server
// message from r, validating all unsigned counts/lengths before allocation so
// fragmented or coalesced WebSocket frames never desynchronize message
// boundaries and malicious headers fail closed immediately.
func readRFBClientMessage(r io.Reader) (rfbClientMessage, error) {
	var typeBuf [1]byte
	if _, err := io.ReadFull(r, typeBuf[:]); err != nil {
		return rfbClientMessage{}, err
	}
	msgType := typeBuf[0]

	switch msgType {
	case rfbMsgSetPixelFormat:
		raw := make([]byte, 20)
		raw[0] = msgType
		if _, err := io.ReadFull(r, raw[1:]); err != nil {
			return rfbClientMessage{}, err
		}
		return rfbClientMessage{Type: msgType, Class: rfbClassDisplay, Raw: raw}, nil

	case rfbMsgSetEncodings:
		var hdr [3]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return rfbClientMessage{}, err
		}
		count := binary.BigEndian.Uint16(hdr[1:3])
		if count > rfbMaxEncodings {
			return rfbClientMessage{}, fmt.Errorf("%w: SetEncodings count %d exceeds %d", errRFBProtocolViolation, count, rfbMaxEncodings)
		}
		encBytes := make([]byte, 4*int(count))
		if count > 0 {
			if _, err := io.ReadFull(r, encBytes); err != nil {
				return rfbClientMessage{}, err
			}
		}
		// Strip ExtendedMouseButtons (-316) so upstream Xvnc never negotiates
		// 7-byte PointerEvent frames and client/server framing stays strictly 6-byte.
		filtered := make([]byte, 0, len(encBytes))
		kept := uint16(0)
		for i := 0; i < int(count); i++ {
			off := i * 4
			enc := int32(binary.BigEndian.Uint32(encBytes[off : off+4]))
			if enc == rfbEncodingExtendedMouseButtons {
				continue
			}
			filtered = append(filtered, encBytes[off:off+4]...)
			kept++
		}
		raw := make([]byte, 4+len(filtered))
		raw[0] = msgType
		raw[1] = hdr[0]
		binary.BigEndian.PutUint16(raw[2:4], kept)
		copy(raw[4:], filtered)
		return rfbClientMessage{Type: msgType, Class: rfbClassDisplay, Raw: raw}, nil

	case rfbMsgFramebufferUpdateReq:
		raw := make([]byte, 10)
		raw[0] = msgType
		if _, err := io.ReadFull(r, raw[1:]); err != nil {
			return rfbClientMessage{}, err
		}
		return rfbClientMessage{Type: msgType, Class: rfbClassDisplay, Raw: raw}, nil

	case rfbMsgKeyEvent:
		raw := make([]byte, 8)
		raw[0] = msgType
		if _, err := io.ReadFull(r, raw[1:]); err != nil {
			return rfbClientMessage{}, err
		}
		return rfbClientMessage{Type: msgType, Class: rfbClassInput, Raw: raw}, nil

	case rfbMsgPointerEvent:
		raw := make([]byte, 6)
		raw[0] = msgType
		if _, err := io.ReadFull(r, raw[1:]); err != nil {
			return rfbClientMessage{}, err
		}
		// ExtendedMouseButtons (-316) is stripped from SetEncodings, so bit 7
		// (0x80) must never be set in PointerEvent buttonMask.
		if raw[1]&0x80 != 0 {
			return rfbClientMessage{}, fmt.Errorf("%w: unexpected ExtendedMouseButtons marker in PointerEvent", errRFBProtocolViolation)
		}
		return rfbClientMessage{Type: msgType, Class: rfbClassInput, Raw: raw}, nil

	case rfbMsgClientCutText:
		var hdr [7]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return rfbClientMessage{}, err
		}
		rawLen := binary.BigEndian.Uint32(hdr[3:7])
		var payloadLen uint64
		if rawLen&0x80000000 != 0 {
			// Extended Clipboard pseudo-encoding uses negative signed int32 length.
			// Explicitly reject 0x80000000 (math.MinInt32) to avoid signed overflow.
			signed := int32(rawLen)
			if signed == math.MinInt32 {
				return rfbClientMessage{}, fmt.Errorf("%w: ClientCutText extended length overflow", errRFBProtocolViolation)
			}
			payloadLen = uint64(-int64(signed))
		} else {
			payloadLen = uint64(rawLen)
		}
		if payloadLen > rfbMaxCutTextBytes {
			return rfbClientMessage{}, fmt.Errorf("%w: ClientCutText length %d exceeds %d", errRFBProtocolViolation, payloadLen, rfbMaxCutTextBytes)
		}
		raw := make([]byte, 8+int(payloadLen))
		raw[0] = msgType
		copy(raw[1:8], hdr[:])
		if payloadLen > 0 {
			if _, err := io.ReadFull(r, raw[8:]); err != nil {
				return rfbClientMessage{}, err
			}
		}
		return rfbClientMessage{Type: msgType, Class: rfbClassInput, Raw: raw}, nil

	case rfbMsgEnableContinuousUpdates:
		raw := make([]byte, 10)
		raw[0] = msgType
		if _, err := io.ReadFull(r, raw[1:]); err != nil {
			return rfbClientMessage{}, err
		}
		return rfbClientMessage{Type: msgType, Class: rfbClassDisplay, Raw: raw}, nil

	case rfbMsgClientFence:
		// [type(1), pad(3), flags(4), length(1), payload(length)]
		var hdr [8]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return rfbClientMessage{}, err
		}
		payloadLen := int(hdr[7])
		if payloadLen > rfbMaxFencePayload {
			return rfbClientMessage{}, fmt.Errorf("%w: ClientFence length %d exceeds %d", errRFBProtocolViolation, payloadLen, rfbMaxFencePayload)
		}
		raw := make([]byte, 9+payloadLen)
		raw[0] = msgType
		copy(raw[1:9], hdr[:])
		if payloadLen > 0 {
			if _, err := io.ReadFull(r, raw[9:]); err != nil {
				return rfbClientMessage{}, err
			}
		}
		return rfbClientMessage{Type: msgType, Class: rfbClassDisplay, Raw: raw}, nil

	case rfbMsgSetDesktopSize:
		// [type(1), pad(1), width(2), height(2), numScreens(1), pad(1), screens(16*numScreens)]
		var hdr [7]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return rfbClientMessage{}, err
		}
		numScreens := int(hdr[5])
		if numScreens > rfbMaxScreens {
			return rfbClientMessage{}, fmt.Errorf("%w: SetDesktopSize screens %d exceeds %d", errRFBProtocolViolation, numScreens, rfbMaxScreens)
		}
		raw := make([]byte, 8+16*numScreens)
		raw[0] = msgType
		copy(raw[1:8], hdr[:])
		if numScreens > 0 {
			if _, err := io.ReadFull(r, raw[8:]); err != nil {
				return rfbClientMessage{}, err
			}
		}
		return rfbClientMessage{Type: msgType, Class: rfbClassDrop, Raw: raw}, nil

	case rfbMsgXVPClient:
		raw := make([]byte, 4)
		raw[0] = msgType
		if _, err := io.ReadFull(r, raw[1:]); err != nil {
			return rfbClientMessage{}, err
		}
		return rfbClientMessage{Type: msgType, Class: rfbClassDrop, Raw: raw}, nil

	case rfbMsgQEMUClient:
		var subBuf [1]byte
		if _, err := io.ReadFull(r, subBuf[:]); err != nil {
			return rfbClientMessage{}, err
		}
		if subBuf[0] != rfbQEMUSubExtendedKey {
			return rfbClientMessage{}, fmt.Errorf("%w: unsupported QEMU submessage %d", errRFBProtocolViolation, subBuf[0])
		}
		// [255, 0, down(2), keysym(4), keycode(4)] = 12 bytes
		raw := make([]byte, 12)
		raw[0] = msgType
		raw[1] = subBuf[0]
		if _, err := io.ReadFull(r, raw[2:]); err != nil {
			return rfbClientMessage{}, err
		}
		return rfbClientMessage{Type: msgType, SubType: subBuf[0], Class: rfbClassInput, Raw: raw}, nil

	default:
		return rfbClientMessage{}, fmt.Errorf("%w: unsupported client message type %d", errRFBProtocolViolation, msgType)
	}
}

type qemuKeyID struct {
	keysym  uint32
	keycode uint32
}

// rfbInputTracker records currently depressed keys, QEMU extended keys, and
// pointer buttons for one RFB connection so that control loss, lease expiry,
// takeover, or client disconnect can synchronously synthesize matching release
// frames and never leave Xvnc with stuck modifiers or stuck drag buttons.
type rfbInputTracker struct {
	mu           sync.Mutex
	pressedKeys  map[uint32]struct{}
	pressedQEMU  map[qemuKeyID]struct{}
	buttonMask   byte
	lastPointerX uint16
	lastPointerY uint16
}

func newRFBInputTracker() *rfbInputTracker {
	return &rfbInputTracker{
		pressedKeys: make(map[uint32]struct{}),
		pressedQEMU: make(map[qemuKeyID]struct{}),
	}
}

// CheckCanRecord verifies that forwarding msg will not exceed the bounded
// tracked held-key ceiling (failing closed so untracked key-downs are never
// forwarded to Xvnc).
func (t *rfbInputTracker) CheckCanRecord(msg rfbClientMessage) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch msg.Type {
	case rfbMsgKeyEvent:
		if len(msg.Raw) == 8 && msg.Raw[1] != 0 {
			keysym := binary.BigEndian.Uint32(msg.Raw[4:8])
			if _, held := t.pressedKeys[keysym]; !held && len(t.pressedKeys) >= rfbMaxTrackedKeys {
				return fmt.Errorf("%w: held key limit %d exceeded", errRFBProtocolViolation, rfbMaxTrackedKeys)
			}
		}
	case rfbMsgQEMUClient:
		if msg.SubType == rfbQEMUSubExtendedKey && len(msg.Raw) == 12 && binary.BigEndian.Uint16(msg.Raw[2:4]) != 0 {
			id := qemuKeyID{
				keysym:  binary.BigEndian.Uint32(msg.Raw[4:8]),
				keycode: binary.BigEndian.Uint32(msg.Raw[8:12]),
			}
			if _, held := t.pressedQEMU[id]; !held && len(t.pressedQEMU) >= rfbMaxTrackedKeys {
				return fmt.Errorf("%w: held QEMU key limit %d exceeded", errRFBProtocolViolation, rfbMaxTrackedKeys)
			}
		}
	}
	return nil
}

func (t *rfbInputTracker) RecordSent(msg rfbClientMessage) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch msg.Type {
	case rfbMsgKeyEvent:
		if len(msg.Raw) != 8 {
			return
		}
		down := msg.Raw[1] != 0
		keysym := binary.BigEndian.Uint32(msg.Raw[4:8])
		if down {
			if len(t.pressedKeys) < rfbMaxTrackedKeys {
				t.pressedKeys[keysym] = struct{}{}
			}
		} else {
			delete(t.pressedKeys, keysym)
		}
	case rfbMsgQEMUClient:
		if msg.SubType != rfbQEMUSubExtendedKey || len(msg.Raw) != 12 {
			return
		}
		down := binary.BigEndian.Uint16(msg.Raw[2:4]) != 0
		id := qemuKeyID{
			keysym:  binary.BigEndian.Uint32(msg.Raw[4:8]),
			keycode: binary.BigEndian.Uint32(msg.Raw[8:12]),
		}
		if down {
			if len(t.pressedQEMU) < rfbMaxTrackedKeys {
				t.pressedQEMU[id] = struct{}{}
			}
		} else {
			delete(t.pressedQEMU, id)
		}
	case rfbMsgPointerEvent:
		if len(msg.Raw) != 6 {
			return
		}
		t.buttonMask = msg.Raw[1]
		t.lastPointerX = binary.BigEndian.Uint16(msg.Raw[2:4])
		t.lastPointerY = binary.BigEndian.Uint16(msg.Raw[4:6])
	}
}

// DrainReleasePayload clears all tracked held inputs and returns a concatenated
// RFB byte slice releasing every held keysym, QEMU extended key, and mouse
// button (or nil if nothing is currently held).
func (t *rfbInputTracker) DrainReleasePayload() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.pressedKeys) == 0 && len(t.pressedQEMU) == 0 && t.buttonMask == 0 {
		return nil
	}
	out := make([]byte, 0, len(t.pressedKeys)*8+len(t.pressedQEMU)*12+6)
	for keysym := range t.pressedKeys {
		var frame [8]byte
		frame[0] = rfbMsgKeyEvent
		frame[1] = 0 // key up
		binary.BigEndian.PutUint32(frame[4:8], keysym)
		out = append(out, frame[:]...)
		delete(t.pressedKeys, keysym)
	}
	for qk := range t.pressedQEMU {
		var frame [12]byte
		frame[0] = rfbMsgQEMUClient
		frame[1] = rfbQEMUSubExtendedKey
		// bytes 2..3 = 0 (key up)
		binary.BigEndian.PutUint32(frame[4:8], qk.keysym)
		binary.BigEndian.PutUint32(frame[8:12], qk.keycode)
		out = append(out, frame[:]...)
		delete(t.pressedQEMU, qk)
	}
	if t.buttonMask != 0 {
		var frame [6]byte
		frame[0] = rfbMsgPointerEvent
		frame[1] = 0 // all buttons up
		binary.BigEndian.PutUint16(frame[2:4], t.lastPointerX)
		binary.BigEndian.PutUint16(frame[4:6], t.lastPointerY)
		out = append(out, frame[:]...)
		t.buttonMask = 0
	}
	return out
}

// rfbHandshakeResult holds verified framebuffer metadata from ServerInit.
type rfbHandshakeResult struct {
	Width  uint16
	Height uint16
	Name   string
}

// performRFB38Handshake executes a strict RFB 3.8 handshake between client
// (clientR/clientW) and container-local Xvnc (serverR/serverW), enforcing
// SecurityType=None on the internal loopback hop and forcing ClientInit
// shared-flag=1 so multiple viewers never evict one another.
func performRFB38Handshake(clientR io.Reader, clientW io.Writer, serverR io.Reader, serverW io.Writer) (rfbHandshakeResult, error) {
	// 1. Server ProtocolVersion -> Client
	var srvVer [12]byte
	if _, err := io.ReadFull(serverR, srvVer[:]); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("read upstream RFB version: %w", err)
	}
	if string(srvVer[:]) != string(rfbVersion38) {
		return rfbHandshakeResult{}, fmt.Errorf("%w: unsupported upstream RFB version %q", errRFBProtocolViolation, string(srvVer[:]))
	}
	if _, err := clientW.Write(rfbVersion38); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("write RFB version to client: %w", err)
	}

	// 2. Client ProtocolVersion -> Server
	var cliVer [12]byte
	if _, err := io.ReadFull(clientR, cliVer[:]); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("read client RFB version: %w", err)
	}
	if string(cliVer[:]) != string(rfbVersion38) {
		return rfbHandshakeResult{}, fmt.Errorf("%w: client must negotiate RFB 003.008", errRFBProtocolViolation)
	}
	if _, err := serverW.Write(rfbVersion38); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("write RFB version to upstream: %w", err)
	}

	// 3. Server SecurityTypes -> Client (strictly advertise SecurityTypeNone=1)
	var numTypesBuf [1]byte
	if _, err := io.ReadFull(serverR, numTypesBuf[:]); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("read upstream security type count: %w", err)
	}
	numTypes := int(numTypesBuf[0])
	if numTypes == 0 || numTypes > rfbMaxSecurityTypes {
		return rfbHandshakeResult{}, fmt.Errorf("%w: invalid upstream security type count %d", errRFBProtocolViolation, numTypes)
	}
	secTypes := make([]byte, numTypes)
	if _, err := io.ReadFull(serverR, secTypes); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("read upstream security types: %w", err)
	}
	hasNone := false
	for _, st := range secTypes {
		if st == rfbSecurityNone {
			hasNone = true
			break
		}
	}
	if !hasNone {
		return rfbHandshakeResult{}, fmt.Errorf("%w: upstream Xvnc does not offer SecurityType None", errRFBProtocolViolation)
	}
	if _, err := clientW.Write([]byte{1, rfbSecurityNone}); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("write security types to client: %w", err)
	}

	// 4. Client SecurityType selection -> Server
	var chosenSec [1]byte
	if _, err := io.ReadFull(clientR, chosenSec[:]); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("read client security type: %w", err)
	}
	if chosenSec[0] != rfbSecurityNone {
		return rfbHandshakeResult{}, fmt.Errorf("%w: client selected unsupported security type %d", errRFBProtocolViolation, chosenSec[0])
	}
	if _, err := serverW.Write([]byte{rfbSecurityNone}); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("write security type to upstream: %w", err)
	}

	// 5. Server SecurityResult -> Client
	var secResult [4]byte
	if _, err := io.ReadFull(serverR, secResult[:]); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("read upstream security result: %w", err)
	}
	if _, err := clientW.Write(secResult[:]); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("write security result to client: %w", err)
	}
	if binary.BigEndian.Uint32(secResult[:]) != 0 {
		return rfbHandshakeResult{}, fmt.Errorf("%w: upstream RFB security handshake failed", errRFBProtocolViolation)
	}

	// 6. ClientInit -> Server (ALWAYS force shared-flag = 1)
	var clientInit [1]byte
	if _, err := io.ReadFull(clientR, clientInit[:]); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("read ClientInit: %w", err)
	}
	if _, err := serverW.Write([]byte{1}); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("write ClientInit to upstream: %w", err)
	}

	// 7. ServerInit -> Client (validate framebuffer geometry & desktop name length)
	var srvInitHdr [24]byte
	if _, err := io.ReadFull(serverR, srvInitHdr[:]); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("read ServerInit header: %w", err)
	}
	w := binary.BigEndian.Uint16(srvInitHdr[0:2])
	h := binary.BigEndian.Uint16(srvInitHdr[2:4])
	if w == 0 || h == 0 || w > rfbMaxFramebufferDim || h > rfbMaxFramebufferDim {
		return rfbHandshakeResult{}, fmt.Errorf("%w: ServerInit dimensions %dx%d out of bounds", errRFBProtocolViolation, w, h)
	}
	nameLen := binary.BigEndian.Uint32(srvInitHdr[20:24])
	if nameLen > rfbMaxDesktopNameBytes {
		return rfbHandshakeResult{}, fmt.Errorf("%w: ServerInit desktop name length %d exceeds %d", errRFBProtocolViolation, nameLen, rfbMaxDesktopNameBytes)
	}
	srvInitFull := make([]byte, 24+int(nameLen))
	copy(srvInitFull[:24], srvInitHdr[:])
	if nameLen > 0 {
		if _, err := io.ReadFull(serverR, srvInitFull[24:]); err != nil {
			return rfbHandshakeResult{}, fmt.Errorf("read ServerInit desktop name: %w", err)
		}
	}
	if _, err := clientW.Write(srvInitFull); err != nil {
		return rfbHandshakeResult{}, fmt.Errorf("write ServerInit to client: %w", err)
	}

	return rfbHandshakeResult{
		Width:  w,
		Height: h,
		Name:   string(srvInitFull[24:]),
	}, nil
}
