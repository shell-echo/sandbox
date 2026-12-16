package recordingwebm

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/pion/rtp"
)

func makeVP8Keyframe(width, height int, payloadLen int) []byte {
	frame := make([]byte, 10+payloadLen)
	frame[0] = 0x10 // bit 0 == 0 => keyframe, show_frame=1
	frame[1] = 0x00
	frame[2] = 0x00
	frame[3] = 0x9d
	frame[4] = 0x01
	frame[5] = 0x2a
	binary.LittleEndian.PutUint16(frame[6:8], uint16(width&0x3fff))
	binary.LittleEndian.PutUint16(frame[8:10], uint16(height&0x3fff))
	for i := 10; i < len(frame); i++ {
		frame[i] = byte(i % 251)
	}
	return frame
}

func makeVP8Interframe(payloadLen int) []byte {
	frame := make([]byte, 4+payloadLen)
	frame[0] = 0x11 // bit 0 == 1 => inter-frame
	for i := 4; i < len(frame); i++ {
		frame[i] = byte((i * 7) % 251)
	}
	return frame
}

func packetizeVP8(seq *uint16, ts uint32, frame []byte, maxChunk int) [][]byte {
	var packets [][]byte
	for offset := 0; offset < len(frame); offset += maxChunk {
		end := offset + maxChunk
		if end > len(frame) {
			end = len(frame)
		}
		desc := byte(0x00)
		if offset == 0 {
			desc = 0x10 // S=1, PID=0
		}
		payload := append([]byte{desc}, frame[offset:end]...)
		pkt := rtp.Packet{
			Header: rtp.Header{
				Version:        2,
				PayloadType:    96,
				SequenceNumber: *seq,
				Timestamp:      ts,
				SSRC:           0x12345678,
				Marker:         end == len(frame),
			},
			Payload: payload,
		}
		*seq++
		raw, err := pkt.Marshal()
		if err != nil {
			panic(err)
		}
		packets = append(packets, raw)
	}
	return packets
}

func ndjsonLine(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	return append(b, '\n')
}

func TestRemuxSegmentsDesktopLiveAndBrowserLive(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name      string
		eventType string
		startKey  string
	}{
		{name: "desktop_live", eventType: "video.rtp", startKey: "media"},
		{name: "browser_live", eventType: "media.rtp", startKey: "video"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seg1, seg2 bytes.Buffer
			seg1.Write(ndjsonLine(t, map[string]any{
				"type":      "stream.start",
				"at":        t0,
				tc.startKey: map[string]int{"width": 1280, "height": 720},
			}))

			seq := uint16(1)
			// Leading delta frame before first keyframe must be skipped cleanly.
			for _, raw := range packetizeVP8(&seq, 90000, makeVP8Interframe(64), 32) {
				seg1.Write(ndjsonLine(t, map[string]any{"type": tc.eventType, "at": t0, "payload": raw}))
			}
			// Keyframe split across multiple RTP packets (dimension 640x360 overrides default).
			for _, raw := range packetizeVP8(&seq, 93000, makeVP8Keyframe(640, 360, 120), 40) {
				seg1.Write(ndjsonLine(t, map[string]any{"type": tc.eventType, "at": t0.Add(33 * time.Millisecond), "payload": raw}))
			}
			// Delta frame at +33ms (3000 ticks at 90kHz).
			for _, raw := range packetizeVP8(&seq, 96000, makeVP8Interframe(80), 40) {
				seg2.Write(ndjsonLine(t, map[string]any{"type": tc.eventType, "at": t0.Add(66 * time.Millisecond), "payload": raw}))
			}
			// Second keyframe at +1000ms (90000 ticks later) starts a new Cluster.
			for _, raw := range packetizeVP8(&seq, 183000, makeVP8Keyframe(640, 360, 90), 50) {
				seg2.Write(ndjsonLine(t, map[string]any{"type": tc.eventType, "at": t0.Add(time.Second), "payload": raw}))
			}

			var out bytes.Buffer
			stats, err := RemuxSegments(context.Background(), [][]byte{seg1.Bytes(), seg2.Bytes()}, &out, Options{})
			if err != nil {
				t.Fatalf("RemuxSegments: %v", err)
			}
			if stats.FramesWritten != 3 || stats.Keyframes != 2 {
				t.Fatalf("stats = %+v, want 3 frames and 2 keyframes", stats)
			}
			if stats.Width != 640 || stats.Height != 360 {
				t.Fatalf("dimensions = %dx%d, want 640x360", stats.Width, stats.Height)
			}
			if stats.DurationMS != 1000 {
				t.Fatalf("DurationMS = %d, want 1000", stats.DurationMS)
			}
			data := out.Bytes()
			if !bytes.HasPrefix(data, []byte{0x1A, 0x45, 0xDF, 0xA3}) {
				t.Fatalf("missing EBML header magic")
			}
			if !bytes.Contains(data, []byte("webm")) || !bytes.Contains(data, []byte("V_VP8")) {
				t.Fatalf("missing webm DocType or V_VP8 CodecID")
			}
			if count := bytes.Count(data, []byte{0x1F, 0x43, 0xB6, 0x75}); count != 2 {
				t.Fatalf("cluster count = %d, want 2", count)
			}
		})
	}
}

func TestRemuxSegmentsRejectsEmptyAndEnforcesLimitsAndContext(t *testing.T) {
	var out bytes.Buffer
	if _, err := RemuxSegments(context.Background(), [][]byte{[]byte(`{"type":"input","action_kind":"pointer"}` + "\n")}, &out, Options{}); !errors.Is(err, ErrNoVideoFrames) {
		t.Fatalf("no video err = %v, want ErrNoVideoFrames", err)
	}

	seq := uint16(1)
	var seg bytes.Buffer
	for _, raw := range packetizeVP8(&seq, 90000, makeVP8Keyframe(320, 240, 200), 100) {
		seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": time.Now().UTC(), "payload": raw}))
	}

	out.Reset()
	if _, err := RemuxSegments(context.Background(), [][]byte{seg.Bytes()}, &out, Options{MaxOutputBytes: 64}); !errors.Is(err, ErrOutputLimitExceeded) {
		t.Fatalf("output limit err = %v, want ErrOutputLimitExceeded", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out.Reset()
	if _, err := RemuxSegments(ctx, [][]byte{seg.Bytes()}, &out, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled err = %v, want context.Canceled", err)
	}
}

func TestRemuxSegmentsDropsLateFramesAndHandlesUint32WrapAround(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	seq := uint16(1)
	var seg bytes.Buffer
	// Frame 1 at RTP TS 90000 (keyframe)
	for _, raw := range packetizeVP8(&seq, 90000, makeVP8Keyframe(640, 360, 40), 100) {
		seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	// Late/out-of-order Frame 2 with earlier RTP TS 87000 (-33ms) must be dropped instead of emitted forward in time.
	for _, raw := range packetizeVP8(&seq, 87000, makeVP8Interframe(40), 100) {
		seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	// Frame 3 at RTP TS 93000 (+33ms)
	for _, raw := range packetizeVP8(&seq, 93000, makeVP8Interframe(40), 100) {
		seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": raw}))
	}

	var out bytes.Buffer
	stats, err := RemuxSegments(context.Background(), [][]byte{seg.Bytes()}, &out, Options{})
	if err != nil {
		t.Fatalf("RemuxSegments: %v", err)
	}
	if stats.FramesWritten != 2 || stats.DroppedFrames != 1 || stats.DurationMS != 33 {
		t.Fatalf("stats = %+v, want 2 frames, 1 dropped, DurationMS=33", stats)
	}

	// Genuine uint32 timestamp wrap across 0xFFFFFFFF -> 0x00000000 (6000 ticks = 66ms).
	var wrapSeg bytes.Buffer
	wrapSeq := uint16(65534) // Also verify uint16 sequence number wrap 65535 -> 0
	for _, raw := range packetizeVP8(&wrapSeq, 0xFFFFF000, makeVP8Keyframe(640, 360, 120), 45) {
		wrapSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	for _, raw := range packetizeVP8(&wrapSeq, 0x00000770, makeVP8Interframe(60), 40) {
		wrapSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
	}
	out.Reset()
	wrapStats, err := RemuxSegments(context.Background(), [][]byte{wrapSeg.Bytes()}, &out, Options{})
	if err != nil {
		t.Fatalf("wrap RemuxSegments: %v", err)
	}
	if wrapStats.FramesWritten != 2 || wrapStats.DurationMS != 66 {
		t.Fatalf("wrap stats = %+v, want 2 frames and DurationMS=66", wrapStats)
	}
}

func TestRemuxSegmentsDropsIntraFramePacketLossAndRejectsCorruptKeyframes(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	// 1. Corrupt keyframe (missing RFC 6386 0x9d 0x01 0x2a sync code) must never initialize WebM.
	badKey := make([]byte, 32)
	badKey[0] = 0x10 // claims keyframe, but sync code is 0x00 0x00 0x00
	seq := uint16(1)
	var badSeg bytes.Buffer
	for _, raw := range packetizeVP8(&seq, 90000, badKey, 64) {
		badSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	for _, raw := range packetizeVP8(&seq, 93000, makeVP8Interframe(40), 64) {
		badSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": raw}))
	}
	var out bytes.Buffer
	if _, err := RemuxSegments(context.Background(), [][]byte{badSeg.Bytes()}, &out, Options{}); !errors.Is(err, ErrNoVideoFrames) {
		t.Fatalf("corrupt keyframe err = %v, want ErrNoVideoFrames", err)
	}

	// 2. Intra-frame missing RTP sequence number drops corrupted frame + subsequent inter-frames until next valid keyframe.
	seq = 10
	var lossSeg bytes.Buffer
	// Frame 1: valid keyframe.
	for _, raw := range packetizeVP8(&seq, 90000, makeVP8Keyframe(640, 360, 100), 40) {
		lossSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	// Frame 2: 3 packets, drop middle packet (seq gap!).
	lossPkts := packetizeVP8(&seq, 93000, makeVP8Interframe(100), 40)
	if len(lossPkts) < 3 {
		t.Fatalf("expected >=3 packets, got %d", len(lossPkts))
	}
	lossSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": lossPkts[0]}))
	lossSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": lossPkts[2]}))
	// Frame 3: inter-frame right after packet loss must be skipped while awaiting recovery keyframe.
	for _, raw := range packetizeVP8(&seq, 96000, makeVP8Interframe(60), 40) {
		lossSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
	}
	// Frame 4: recovery keyframe restores output.
	for _, raw := range packetizeVP8(&seq, 99000, makeVP8Keyframe(640, 360, 80), 40) {
		lossSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(99 * time.Millisecond), "payload": raw}))
	}

	out.Reset()
	stats, err := RemuxSegments(context.Background(), [][]byte{lossSeg.Bytes()}, &out, Options{})
	if err != nil {
		t.Fatalf("loss recovery RemuxSegments: %v", err)
	}
	if stats.FramesWritten != 2 || stats.Keyframes != 2 || stats.DroppedFrames < 2 {
		t.Fatalf("loss recovery stats = %+v, want 2 frames, 2 keyframes, >=2 dropped", stats)
	}

	// 3. Whole-frame cross-frame sequence gap drops subsequent inter-frame until next keyframe,
	//    and duplicate RTP timestamp frame is dropped cleanly.
	seq = 100
	var gapSeg bytes.Buffer
	// Keyframe (seq 100..101)
	for _, raw := range packetizeVP8(&seq, 90000, makeVP8Keyframe(640, 360, 60), 40) {
		gapSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	// Duplicate frame with identical RTP TS 90000 -> must be dropped!
	for _, raw := range packetizeVP8(&seq, 90000, makeVP8Interframe(40), 100) {
		gapSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	// Simulate an entire reference frame dropped on the wire (advance seq by 2 without emitting!).
	seq += 2
	// Inter-frame after whole-frame gap -> must be dropped while awaiting keyframe!
	for _, raw := range packetizeVP8(&seq, 96000, makeVP8Interframe(60), 40) {
		gapSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
	}
	// Recovery keyframe restores output.
	for _, raw := range packetizeVP8(&seq, 99000, makeVP8Keyframe(640, 360, 60), 40) {
		gapSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(99 * time.Millisecond), "payload": raw}))
	}
	out.Reset()
	gapStats, err := RemuxSegments(context.Background(), [][]byte{gapSeg.Bytes()}, &out, Options{})
	if err != nil {
		t.Fatalf("cross-frame gap RemuxSegments: %v", err)
	}
	if gapStats.FramesWritten != 2 || gapStats.Keyframes != 2 || gapStats.DroppedFrames != 2 {
		t.Fatalf("cross-frame gap stats = %+v, want 2 frames, 2 keyframes, 2 dropped", gapStats)
	}
}

func packetizeVP8WithSSRC(ssrc uint32, seq *uint16, ts uint32, frame []byte, maxChunk int) [][]byte {
	var packets [][]byte
	for offset := 0; offset < len(frame); offset += maxChunk {
		end := offset + maxChunk
		if end > len(frame) {
			end = len(frame)
		}
		desc := byte(0x00)
		if offset == 0 {
			desc = 0x10 // S=1, PID=0
		}
		payload := append([]byte{desc}, frame[offset:end]...)
		pkt := rtp.Packet{
			Header: rtp.Header{
				Version:        2,
				PayloadType:    96,
				SequenceNumber: *seq,
				Timestamp:      ts,
				SSRC:           ssrc,
				Marker:         end == len(frame),
			},
			Payload: payload,
		}
		*seq++
		raw, err := pkt.Marshal()
		if err != nil {
			panic(err)
		}
		packets = append(packets, raw)
	}
	return packets
}

func TestRemuxSegmentsSSRCSwitchBackLateTailIsolationAndDuplicateFirstFrame(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	// 1. Legal SSRC switch-back: A keyframe -> B keyframe -> A new keyframe must emit all 3 keyframes.
	seqA, seqB := uint16(1), uint16(100)
	var switchBack bytes.Buffer
	for _, raw := range packetizeVP8WithSSRC(0xAAA, &seqA, 90000, makeVP8Keyframe(640, 360, 60), 100) {
		switchBack.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	for _, raw := range packetizeVP8WithSSRC(0xBBB, &seqB, 180000, makeVP8Keyframe(640, 360, 60), 100) {
		switchBack.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": raw}))
	}
	for _, raw := range packetizeVP8WithSSRC(0xAAA, &seqA, 99000, makeVP8Keyframe(640, 360, 60), 100) {
		switchBack.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
	}
	var out bytes.Buffer
	sbStats, err := RemuxSegments(context.Background(), [][]byte{switchBack.Bytes()}, &out, Options{})
	if err != nil {
		t.Fatalf("switch-back RemuxSegments: %v", err)
	}
	if sbStats.FramesWritten != 3 || sbStats.Keyframes != 3 || sbStats.DroppedFrames != 0 {
		t.Fatalf("switch-back stats = %+v, want 3 frames, 3 keyframes, 0 dropped", sbStats)
	}

	// 2. Late continuation/tail packet from old SSRC A MUST NOT disrupt established stream B.
	seqA, seqB = uint16(1), uint16(50)
	var tailSeg bytes.Buffer
	for _, raw := range packetizeVP8WithSSRC(0xAAA, &seqA, 90000, makeVP8Keyframe(640, 360, 60), 100) {
		tailSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	// Prepare a multi-packet frame on A and hold back its tail packet.
	aMulti := packetizeVP8WithSSRC(0xAAA, &seqA, 93000, makeVP8Interframe(80), 40)
	// Switch to B with keyframe.
	for _, raw := range packetizeVP8WithSSRC(0xBBB, &seqB, 180000, makeVP8Keyframe(640, 360, 60), 100) {
		tailSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": raw}))
	}
	// Delayed tail packet from A arrives now.
	tailSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(40 * time.Millisecond), "payload": aMulti[len(aMulti)-1]}))
	// Continuous inter-frame on B MUST still be emitted cleanly!
	for _, raw := range packetizeVP8WithSSRC(0xBBB, &seqB, 183000, makeVP8Interframe(60), 100) {
		tailSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
	}
	out.Reset()
	tailStats, err := RemuxSegments(context.Background(), [][]byte{tailSeg.Bytes()}, &out, Options{})
	if err != nil {
		t.Fatalf("late tail RemuxSegments: %v", err)
	}
	if tailStats.FramesWritten != 3 || tailStats.DroppedFrames != 1 {
		t.Fatalf("late tail stats = %+v, want 3 frames and 1 dropped", tailStats)
	}

	// 3. Duplicate first keyframe (single-packet AND multi-packet) with identical RTP TS & seq
	//    and advancing wall-clock MUST be dropped WITHOUT breaking subsequent valid inter-frames (N-P2-01).
	for _, tc := range []struct {
		name     string
		maxChunk int
	}{
		{name: "single_packet_keyframe", maxChunk: 200},
		{name: "multi_packet_keyframe", maxChunk: 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seqDup := uint16(42)
			firstPkts := packetizeVP8WithSSRC(0xCCC, &seqDup, 9000, makeVP8Keyframe(640, 360, 70), tc.maxChunk)
			i1Pkts := packetizeVP8WithSSRC(0xCCC, &seqDup, 12000, makeVP8Interframe(50), tc.maxChunk)
			i2Pkts := packetizeVP8WithSSRC(0xCCC, &seqDup, 15000, makeVP8Interframe(50), tc.maxChunk)
			var dupSeg bytes.Buffer
			for _, raw := range firstPkts {
				dupSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
			}
			for _, raw := range firstPkts {
				dupSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(20 * time.Millisecond), "payload": raw}))
			}
			for _, raw := range i1Pkts {
				dupSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": raw}))
			}
			for _, raw := range i2Pkts {
				dupSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
			}
			out.Reset()
			dupStats, err := RemuxSegments(context.Background(), [][]byte{dupSeg.Bytes()}, &out, Options{})
			if err != nil {
				t.Fatalf("dup keyframe + inter-frames RemuxSegments: %v", err)
			}
			if dupStats.FramesWritten != 3 || dupStats.Keyframes != 1 || dupStats.DroppedFrames != 1 {
				t.Fatalf("dup keyframe stats = %+v, want 3 frames, 1 keyframe, 1 dropped", dupStats)
			}
		})
	}

	// 4. Retransmission of old SSRC A's exact original keyframe after switching to B MUST NOT
	//    hijack active stream B or disrupt B's subsequent inter-frame (N-P2-02).
	seqA, seqB = uint16(1), uint16(100)
	aKeyOrig := packetizeVP8WithSSRC(0xAAA, &seqA, 90000, makeVP8Keyframe(640, 360, 60), 40)
	bKey := packetizeVP8WithSSRC(0xBBB, &seqB, 180000, makeVP8Keyframe(640, 360, 60), 40)
	bInter := packetizeVP8WithSSRC(0xBBB, &seqB, 183000, makeVP8Interframe(50), 40)
	var hijackSeg bytes.Buffer
	for _, raw := range aKeyOrig {
		hijackSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
	}
	for _, raw := range bKey {
		hijackSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": raw}))
	}
	// Exact retransmission of A's old keyframe arrives while B is active.
	for _, raw := range aKeyOrig {
		hijackSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(40 * time.Millisecond), "payload": raw}))
	}
	// B's continuous inter-frame MUST still be accepted cleanly!
	for _, raw := range bInter {
		hijackSeg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
	}
	out.Reset()
	hijackStats, err := RemuxSegments(context.Background(), [][]byte{hijackSeg.Bytes()}, &out, Options{})
	if err != nil {
		t.Fatalf("old SSRC retransmit RemuxSegments: %v", err)
	}
	if hijackStats.FramesWritten != 3 || hijackStats.Keyframes != 2 || hijackStats.DroppedFrames != 1 {
		t.Fatalf("old SSRC retransmit stats = %+v, want 3 frames, 2 keyframes, 1 dropped", hijackStats)
	}
}

func TestRemuxSegmentsDelayedKeyframeRetransmitPreservesActiveReferenceChain(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name     string
		maxChunk int
		wantPkts int
	}{
		{name: "single_packet_keyframe", maxChunk: 200, wantPkts: 1},
		{name: "three_packet_keyframe", maxChunk: 30, wantPkts: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seq := uint16(42)
			kPkts := packetizeVP8WithSSRC(0xDDD, &seq, 9000, makeVP8Keyframe(640, 360, 70), tc.maxChunk)
			if len(kPkts) != tc.wantPkts {
				t.Fatalf("expected %d keyframe packets, got %d", tc.wantPkts, len(kPkts))
			}
			i1Pkts := packetizeVP8WithSSRC(0xDDD, &seq, 12000, makeVP8Interframe(50), 200)
			i2Pkts := packetizeVP8WithSSRC(0xDDD, &seq, 15000, makeVP8Interframe(50), 200)

			// Sequence: K -> I1 -> delayed retransmit K -> I2 (F5-P2-01).
			var seg bytes.Buffer
			for _, raw := range kPkts {
				seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
			}
			for _, raw := range i1Pkts {
				seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": raw}))
			}
			for _, raw := range kPkts {
				seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(45 * time.Millisecond), "payload": raw}))
			}
			for _, raw := range i2Pkts {
				seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
			}

			var out bytes.Buffer
			stats, err := RemuxSegments(context.Background(), [][]byte{seg.Bytes()}, &out, Options{})
			if err != nil {
				t.Fatalf("RemuxSegments: %v", err)
			}
			if stats.FramesWritten != 3 || stats.Keyframes != 1 || stats.DroppedFrames != 1 {
				t.Fatalf("delayed retransmit stats = %+v, want 3 frames, 1 keyframe, 1 dropped", stats)
			}
		})
	}

	t.Run("stray_delayed_continuation_packet", func(t *testing.T) {
		seq := uint16(42)
		kPkts := packetizeVP8WithSSRC(0xDDD, &seq, 9000, makeVP8Keyframe(640, 360, 70), 30)
		i1Pkts := packetizeVP8WithSSRC(0xDDD, &seq, 12000, makeVP8Interframe(50), 200)
		i2Pkts := packetizeVP8WithSSRC(0xDDD, &seq, 15000, makeVP8Interframe(50), 200)

		var seg bytes.Buffer
		for _, raw := range kPkts {
			seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
		}
		for _, raw := range i1Pkts {
			seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": raw}))
		}
		// Stray middle continuation packet (seq=43) of earlier K arrives without start packet.
		seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(45 * time.Millisecond), "payload": kPkts[1]}))
		for _, raw := range i2Pkts {
			seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
		}

		var out bytes.Buffer
		stats, err := RemuxSegments(context.Background(), [][]byte{seg.Bytes()}, &out, Options{})
		if err != nil {
			t.Fatalf("RemuxSegments: %v", err)
		}
		if stats.FramesWritten != 3 || stats.Keyframes != 1 || stats.DroppedFrames != 1 {
			t.Fatalf("stray continuation stats = %+v, want 3 frames, 1 keyframe, 1 dropped", stats)
		}
	})

	t.Run("wraparound_seq_and_rtp_ts_delayed_retransmit", func(t *testing.T) {
		seq := uint16(65535)
		kPkts := packetizeVP8WithSSRC(0xEEE, &seq, 0xFFFFF000, makeVP8Keyframe(640, 360, 60), 200)
		i1Pkts := packetizeVP8WithSSRC(0xEEE, &seq, 0x00000770, makeVP8Interframe(50), 200)
		i2Pkts := packetizeVP8WithSSRC(0xEEE, &seq, 0x00001328, makeVP8Interframe(50), 200)

		var seg bytes.Buffer
		for _, raw := range kPkts {
			seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0, "payload": raw}))
		}
		for _, raw := range i1Pkts {
			seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(33 * time.Millisecond), "payload": raw}))
		}
		for _, raw := range kPkts {
			seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(45 * time.Millisecond), "payload": raw}))
		}
		for _, raw := range i2Pkts {
			seg.Write(ndjsonLine(t, map[string]any{"type": "video.rtp", "at": t0.Add(66 * time.Millisecond), "payload": raw}))
		}

		var out bytes.Buffer
		stats, err := RemuxSegments(context.Background(), [][]byte{seg.Bytes()}, &out, Options{})
		if err != nil {
			t.Fatalf("RemuxSegments: %v", err)
		}
		if stats.FramesWritten != 3 || stats.Keyframes != 1 || stats.DroppedFrames != 1 {
			t.Fatalf("wraparound delayed retransmit stats = %+v, want 3 frames, 1 keyframe, 1 dropped", stats)
		}
	})
}

func BenchmarkRemuxSegments30FPS(b *testing.B) {
	// Simulate 10 seconds of 30fps VP8 video (300 frames, ~4 KiB/frame => ~1.2 MiB).
	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	var seg bytes.Buffer
	seq := uint16(1)
	for i := 0; i < 300; i++ {
		var frame []byte
		if i%60 == 0 {
			frame = makeVP8Keyframe(1280, 720, 4096)
		} else {
			frame = makeVP8Interframe(4096)
		}
		for _, raw := range packetizeVP8(&seq, uint32(90000+i*3000), frame, 1200) {
			line, _ := json.Marshal(map[string]any{"type": "video.rtp", "at": t0.Add(time.Duration(i*33) * time.Millisecond), "payload": raw})
			seg.Write(line)
			seg.WriteByte('\n')
		}
	}
	segments := [][]byte{seg.Bytes()}

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := RemuxSegments(context.Background(), segments, io.Discard, Options{}); err != nil {
			b.Fatalf("RemuxSegments: %v", err)
		}
	}
}
