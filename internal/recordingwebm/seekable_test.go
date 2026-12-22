package recordingwebm

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func makeSyntheticVP8Keyframe(w, h int, padBytes int) []byte {
	frame := make([]byte, 10+padBytes)
	// 3-byte frame tag: bit 0 = 0 (keyframe), show_frame = 1 (bit 4)
	frame[0] = 0x10
	frame[1] = 0x00
	frame[2] = 0x00
	// RFC 6386 VP8 keyframe sync code
	frame[3] = 0x9d
	frame[4] = 0x01
	frame[5] = 0x2a
	binary.LittleEndian.PutUint16(frame[6:8], uint16(w&0x3fff))
	binary.LittleEndian.PutUint16(frame[8:10], uint16(h&0x3fff))
	for i := 10; i < len(frame); i++ {
		frame[i] = byte(i % 251)
	}
	return frame
}

func makeSyntheticVP8Interframe(padBytes int) []byte {
	frame := make([]byte, 4+padBytes)
	// bit 0 = 1 (interframe)
	frame[0] = 0x11
	frame[1] = 0x00
	frame[2] = 0x00
	frame[3] = 0x42
	return frame
}

func TestSeekableWriterProducesVerifiedIndexedWebM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.webm")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer func() { _ = f.Close() }()

	w, err := NewSeekableWriter(f, SeekableOptions{MaxOutputBytes: 10 << 20})
	if err != nil {
		t.Fatalf("NewSeekableWriter: %v", err)
	}

	// Leading inter-frame and corrupt keyframe must be dropped safely.
	if err := w.WriteFrame(0, 67, makeSyntheticVP8Interframe(16)); err != nil {
		t.Fatalf("WriteFrame leading inter: %v", err)
	}
	if err := w.WriteFrame(67, 67, []byte{0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); err != nil {
		t.Fatalf("WriteFrame corrupt kf: %v", err)
	}

	// Emit 3 GOPs (keyframes at 0ms, 2000ms, 4000ms) with inter-frames in between.
	for gop := 0; gop < 3; gop++ {
		baseMS := uint64(gop * 2000)
		if err := w.WriteFrame(baseMS, 67, makeSyntheticVP8Keyframe(1280, 720, 64)); err != nil {
			t.Fatalf("WriteFrame keyframe %d: %v", gop, err)
		}
		for i := 1; i < 30; i++ {
			pts := baseMS + uint64(i*67)
			if i == 29 {
				pts = baseMS + 1933
			}
			if err := w.WriteFrame(pts, 67, makeSyntheticVP8Interframe(32)); err != nil {
				t.Fatalf("WriteFrame inter %d/%d: %v", gop, i, err)
			}
		}
	}

	// Late out-of-order frame must be dropped.
	if err := w.WriteFrame(1000, 67, makeSyntheticVP8Interframe(16)); err != nil {
		t.Fatalf("WriteFrame late: %v", err)
	}

	stats, err := w.Close()
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	if stats.Width != 1280 || stats.Height != 720 {
		t.Fatalf("unexpected dimensions: %dx%d", stats.Width, stats.Height)
	}
	if stats.Keyframes != 3 || stats.CuePoints != 3 {
		t.Fatalf("expected 3 keyframes and 3 cue points, got kf=%d cues=%d", stats.Keyframes, stats.CuePoints)
	}
	if stats.FramesWritten != 90 {
		t.Fatalf("expected 90 frames, got %d", stats.FramesWritten)
	}
	if stats.DroppedFrames != 3 {
		t.Fatalf("expected 3 dropped frames, got %d", stats.DroppedFrames)
	}
	if stats.DurationMS != 6000 {
		t.Fatalf("expected duration 6000ms, got %dms", stats.DurationMS)
	}

	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Size() != stats.BytesWritten {
		t.Fatalf("file size %d != stats.BytesWritten %d", info.Size(), stats.BytesWritten)
	}

	ver, err := VerifySeekableWebM(f, info.Size())
	if err != nil {
		t.Fatalf("VerifySeekableWebM failed: %v", err)
	}
	if ver.Width != 1280 || ver.Height != 720 || ver.DurationMS != 6000 || ver.CuePoints != 3 {
		t.Fatalf("unexpected verification result: %+v", ver)
	}
}

func TestSeekableWriterRejectsEmptyAndEnforcesByteLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.webm")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer func() { _ = f.Close() }()

	w, err := NewSeekableWriter(f, SeekableOptions{})
	if err != nil {
		t.Fatalf("NewSeekableWriter: %v", err)
	}
	_ = w.WriteFrame(0, 67, makeSyntheticVP8Interframe(16))
	if _, err := w.Close(); !errors.Is(err, ErrNoVideoFrames) {
		t.Fatalf("expected ErrNoVideoFrames, got %v", err)
	}

	// Byte limit test.
	path2 := filepath.Join(t.TempDir(), "limited.webm")
	f2, err := os.Create(path2)
	if err != nil {
		t.Fatalf("create2: %v", err)
	}
	defer func() { _ = f2.Close() }()

	w2, err := NewSeekableWriter(f2, SeekableOptions{MaxOutputBytes: 400})
	if err != nil {
		t.Fatalf("NewSeekableWriter2: %v", err)
	}
	err = w2.WriteFrame(0, 67, makeSyntheticVP8Keyframe(640, 480, 500))
	if !errors.Is(err, ErrOutputLimitExceeded) {
		t.Fatalf("expected ErrOutputLimitExceeded, got %v", err)
	}
}

func TestVerifySeekableWebMRejectsCorruptedContainer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corrupt.webm")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer func() { _ = f.Close() }()

	w, err := NewSeekableWriter(f, SeekableOptions{})
	if err != nil {
		t.Fatalf("NewSeekableWriter: %v", err)
	}
	if err := w.WriteFrame(0, 67, makeSyntheticVP8Keyframe(640, 480, 32)); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	stats, err := w.Close()
	if err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Truncate trailing Cues bytes -> must fail verification.
	if _, err := VerifySeekableWebM(f, stats.BytesWritten-5); !errors.Is(err, ErrInvalidSeekableWebM) {
		t.Fatalf("expected ErrInvalidSeekableWebM on truncated file, got %v", err)
	}

	// Corrupt VP8 keyframe first-partition size to exceed payload bounds -> must fail.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// Locate the VP8 sync code 0x9d 0x01 0x2a and corrupt the 3-byte frame tag right before it
	// so first_part_size (bits 5..23) is huge (> remaining frame length).
	syncIdx := -1
	for i := 3; i+3 <= len(raw); i++ {
		if raw[i] == 0x9d && raw[i+1] == 0x01 && raw[i+2] == 0x2a {
			syncIdx = i
			break
		}
	}
	if syncIdx < 3 {
		t.Fatal("could not locate VP8 sync code in test WebM")
	}
	badPart := append([]byte(nil), raw...)
	badPart[syncIdx-3] = 0xf0
	badPart[syncIdx-2] = 0xff
	badPart[syncIdx-1] = 0xff
	pBad := filepath.Join(t.TempDir(), "badpart.webm")
	if err := os.WriteFile(pBad, badPart, 0o600); err != nil {
		t.Fatalf("WriteFile badPart: %v", err)
	}
	fBad, err := os.Open(pBad)
	if err != nil {
		t.Fatalf("Open badPart: %v", err)
	}
	defer func() { _ = fBad.Close() }()
	if _, err := VerifySeekableWebM(fBad, int64(len(badPart))); !errors.Is(err, ErrInvalidSeekableWebM) {
		t.Fatalf("expected ErrInvalidSeekableWebM on out-of-bounds VP8 first partition, got %v", err)
	}

	// Corrupt SimpleBlock flags byte (immediately before the VP8 frame tag) to set lacing bits -> must fail.
	badLace := append([]byte(nil), raw...)
	badLace[syncIdx-4] |= 0x06 // EBML lacing bits
	pLace := filepath.Join(t.TempDir(), "badlace.webm")
	if err := os.WriteFile(pLace, badLace, 0o600); err != nil {
		t.Fatalf("WriteFile badLace: %v", err)
	}
	fLace, err := os.Open(pLace)
	if err != nil {
		t.Fatalf("Open badLace: %v", err)
	}
	defer func() { _ = fLace.Close() }()
	if _, err := VerifySeekableWebM(fLace, int64(len(badLace))); !errors.Is(err, ErrInvalidSeekableWebM) {
		t.Fatalf("expected ErrInvalidSeekableWebM on laced SimpleBlock, got %v", err)
	}
}
