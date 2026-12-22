package recording

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/shell-echo/sandbox/internal/recordingwebm"
)

const (
	segmentMagic        = "SBXR0001"
	segmentHeaderSize   = 8 + 2 + 2 + 4 + 8 + 8 + 4 // 36 bytes
	segmentFrameHdrSize = 8 + 4 + 1 + 4             // 17 bytes
	segmentFlagKeyframe = 0x01
)

var (
	// ErrCorruptSegment is returned when a persisted binary segment fails magic,
	// keyframe, length, or CRC32 integrity verification.
	ErrCorruptSegment = errors.New("corrupt recording segment")
)

// SegmentFrame is one VP8 video frame stored inside a keyframe-aligned segment.
type SegmentFrame struct {
	PTSMS      uint64
	DurationMS uint32
	Keyframe   bool
	Payload    []byte
}

// SegmentBuilder accumulates frames for a single keyframe-aligned segment in
// bounded memory before atomic persistence.
type SegmentBuilder struct {
	buf           bytes.Buffer
	width         int
	height        int
	frameCount    int
	firstPTSMS    uint64
	lastPTSMS     uint64
	lastFrameDurM uint32
}

// NewSegmentBuilder initializes a builder for a new segment.
func NewSegmentBuilder() *SegmentBuilder {
	return &SegmentBuilder{}
}

// FrameCount returns the number of frames currently buffered.
func (b *SegmentBuilder) FrameCount() int {
	return b.frameCount
}

// PayloadBytes returns the current encoded frame byte size (excluding fixed header/CRC).
func (b *SegmentBuilder) PayloadBytes() int {
	return b.buf.Len()
}

// SpanMS returns the media duration spanned by buffered frames in milliseconds.
func (b *SegmentBuilder) SpanMS() uint64 {
	if b.frameCount == 0 {
		return 0
	}
	return (b.lastPTSMS - b.firstPTSMS) + uint64(b.lastFrameDurM)
}

// EstimatedEncodedBytes returns the final serialized byte length if built now.
func (b *SegmentBuilder) EstimatedEncodedBytes() int64 {
	if b.frameCount == 0 {
		return 0
	}
	return int64(segmentHeaderSize + b.buf.Len() + 4)
}

// Append adds one frame to the segment. The very first frame MUST be a
// validated RFC 6386 VP8 keyframe.
func (b *SegmentBuilder) Append(frame SegmentFrame) error {
	if len(frame.Payload) < 3 {
		return fmt.Errorf("%w: frame payload too short", ErrCorruptSegment)
	}
	if b.frameCount == 0 {
		if !frame.Keyframe {
			return fmt.Errorf("%w: segment must begin with a VP8 keyframe", ErrCorruptSegment)
		}
		w, h, ok := recordingwebm.ParseVP8KeyframeDimensions(frame.Payload)
		if !ok {
			return fmt.Errorf("%w: segment leading frame failed RFC 6386 VP8 keyframe check", ErrCorruptSegment)
		}
		b.width = w
		b.height = h
		b.firstPTSMS = frame.PTSMS
	}
	var fh [segmentFrameHdrSize]byte
	binary.BigEndian.PutUint64(fh[0:8], frame.PTSMS)
	binary.BigEndian.PutUint32(fh[8:12], frame.DurationMS)
	if frame.Keyframe {
		fh[12] = segmentFlagKeyframe
	}
	binary.BigEndian.PutUint32(fh[13:17], uint32(len(frame.Payload)))
	b.buf.Write(fh[:])
	b.buf.Write(frame.Payload)
	b.frameCount++
	b.lastPTSMS = frame.PTSMS
	b.lastFrameDurM = frame.DurationMS
	return nil
}

// Build finalizes the segment into an immutable binary blob with a trailing
// IEEE CRC32 checksum and returns both the blob and its SegmentMeta.
func (b *SegmentBuilder) Build(seq int, fileName string) ([]byte, SegmentMeta, error) {
	if b.frameCount == 0 {
		return nil, SegmentMeta{}, fmt.Errorf("%w: empty segment", ErrCorruptSegment)
	}
	total := segmentHeaderSize + b.buf.Len() + 4
	out := make([]byte, total)
	copy(out[0:8], segmentMagic)
	binary.BigEndian.PutUint16(out[8:10], uint16(b.width))
	binary.BigEndian.PutUint16(out[10:12], uint16(b.height))
	binary.BigEndian.PutUint32(out[12:16], uint32(b.frameCount))
	binary.BigEndian.PutUint64(out[16:24], b.firstPTSMS)
	binary.BigEndian.PutUint64(out[24:32], b.lastPTSMS)
	binary.BigEndian.PutUint32(out[32:36], b.lastFrameDurM)
	copy(out[segmentHeaderSize:segmentHeaderSize+b.buf.Len()], b.buf.Bytes())

	sum := crc32.ChecksumIEEE(out[:total-4])
	binary.BigEndian.PutUint32(out[total-4:], sum)

	meta := SegmentMeta{
		Sequence:      seq,
		FileName:      fileName,
		SizeBytes:     int64(total),
		FrameCount:    b.frameCount,
		FirstPTSMS:    b.firstPTSMS,
		LastPTSMS:     b.lastPTSMS,
		LastFrameDurM: b.lastFrameDurM,
		Width:         b.width,
		Height:        b.height,
		CRC32:         sum,
	}
	return out, meta, nil
}

// Reset clears the builder for reuse, releasing oversized backing allocations
// (> 4 MiB) so transient spikes never stay pinned in RAM.
func (b *SegmentBuilder) Reset() {
	if b.buf.Cap() > 4<<20 {
		b.buf = bytes.Buffer{}
	} else {
		b.buf.Reset()
	}
	b.width = 0
	b.height = 0
	b.frameCount = 0
	b.firstPTSMS = 0
	b.lastPTSMS = 0
	b.lastFrameDurM = 0
}

// ReadSegmentFrames streams frames sequentially from r with O(1) frame RAM,
// verifying the segment magic, leading RFC 6386 VP8 keyframe, frame bounds,
// and trailing IEEE CRC32 checksum.
func ReadSegmentFrames(r io.Reader, maxFrameBytes int, fn func(SegmentFrame) error) (SegmentMeta, error) {
	if maxFrameBytes <= 0 {
		maxFrameBytes = recordingwebm.DefaultMaxFrameBytes
	}
	br := bufio.NewReaderSize(r, 64<<10)
	h := crc32.NewIEEE()
	tr := io.TeeReader(br, h)

	var hdr [segmentHeaderSize]byte
	if _, err := io.ReadFull(tr, hdr[:]); err != nil {
		return SegmentMeta{}, fmt.Errorf("%w: truncated segment header: %v", ErrCorruptSegment, err)
	}
	if string(hdr[0:8]) != segmentMagic {
		return SegmentMeta{}, fmt.Errorf("%w: bad segment magic", ErrCorruptSegment)
	}
	width := int(binary.BigEndian.Uint16(hdr[8:10]))
	height := int(binary.BigEndian.Uint16(hdr[10:12]))
	frameCount := int(binary.BigEndian.Uint32(hdr[12:16]))
	firstPTS := binary.BigEndian.Uint64(hdr[16:24])
	lastPTS := binary.BigEndian.Uint64(hdr[24:32])
	lastDur := binary.BigEndian.Uint32(hdr[32:36])
	if width <= 0 || height <= 0 || frameCount <= 0 || frameCount > recordingwebm.DefaultMaxFrames {
		return SegmentMeta{}, fmt.Errorf("%w: invalid segment header fields", ErrCorruptSegment)
	}

	var totalBytes int64 = segmentHeaderSize
	var payloadBuf []byte
	for i := 0; i < frameCount; i++ {
		var fh [segmentFrameHdrSize]byte
		if _, err := io.ReadFull(tr, fh[:]); err != nil {
			return SegmentMeta{}, fmt.Errorf("%w: truncated frame header %d: %v", ErrCorruptSegment, i, err)
		}
		pts := binary.BigEndian.Uint64(fh[0:8])
		dur := binary.BigEndian.Uint32(fh[8:12])
		flags := fh[12]
		plen := int(binary.BigEndian.Uint32(fh[13:17]))
		if plen < 3 || plen > maxFrameBytes {
			return SegmentMeta{}, fmt.Errorf("%w: invalid frame payload size %d", ErrCorruptSegment, plen)
		}
		if cap(payloadBuf) < plen {
			payloadBuf = make([]byte, plen)
		} else {
			payloadBuf = payloadBuf[:plen]
		}
		if _, err := io.ReadFull(tr, payloadBuf); err != nil {
			return SegmentMeta{}, fmt.Errorf("%w: truncated frame payload %d: %v", ErrCorruptSegment, i, err)
		}
		totalBytes += int64(segmentFrameHdrSize + plen)

		isKF := (flags & segmentFlagKeyframe) != 0
		if i == 0 {
			if !isKF || !recordingwebm.IsVP8Keyframe(payloadBuf) {
				return SegmentMeta{}, fmt.Errorf("%w: first frame in segment is not a valid VP8 keyframe", ErrCorruptSegment)
			}
		}
		if fn != nil {
			if err := fn(SegmentFrame{
				PTSMS:      pts,
				DurationMS: dur,
				Keyframe:   isKF,
				Payload:    payloadBuf,
			}); err != nil {
				return SegmentMeta{}, err
			}
		}
	}

	// Read trailing 4-byte CRC directly from br (not TeeReader).
	var crcBuf [4]byte
	if _, err := io.ReadFull(br, crcBuf[:]); err != nil {
		return SegmentMeta{}, fmt.Errorf("%w: truncated segment checksum: %v", ErrCorruptSegment, err)
	}
	expectedCRC := binary.BigEndian.Uint32(crcBuf[:])
	if got := h.Sum32(); got != expectedCRC {
		return SegmentMeta{}, fmt.Errorf("%w: checksum mismatch (got 0x%08x, want 0x%08x)", ErrCorruptSegment, got, expectedCRC)
	}
	totalBytes += 4

	// Reject unexpected trailing garbage.
	var extra [1]byte
	if n, err := br.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return SegmentMeta{}, fmt.Errorf("%w: unexpected trailing data", ErrCorruptSegment)
	}

	return SegmentMeta{
		SizeBytes:     totalBytes,
		FrameCount:    frameCount,
		FirstPTSMS:    firstPTS,
		LastPTSMS:     lastPTS,
		LastFrameDurM: lastDur,
		Width:         width,
		Height:        height,
		CRC32:         expectedCRC,
	}, nil
}
