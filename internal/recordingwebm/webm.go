// Package recordingwebm provides a zero-transcode, streaming VP8 RTP-to-WebM
// container muxer for Product BrowserLive and DesktopLive recordings.
//
// Because Gateway recordings already store encoded VP8 RTP packets, remuxing
// into a standard EBML/Matroska WebM container performs no pixel decoding or
// re-encoding, keeping CPU usage negligible and memory bounded to a single
// frame in flight.
package recordingwebm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
)

const (
	DefaultWidth           = 1280
	DefaultHeight          = 720
	DefaultMaxFrameBytes   = 4 << 20  // 4 MiB per assembled VP8 frame
	DefaultMaxOutputBytes  = 64 << 20 // 64 MiB max exported WebM size
	DefaultMaxFrames       = 180000   // ~100 minutes at 30fps
	maxClusterSpanMillis   = 5000     // start a new cluster every 5s or on keyframe
	maxSimpleBlockOffsetMS = 30000    // int16 max is 32767ms; rotate safely earlier
	vp8ClockHz             = 90000
)

var (
	// ErrNoVideoFrames is returned when recording segments contain no decodable
	// VP8 video frames (e.g., metadata-only or non-video recordings).
	ErrNoVideoFrames = errors.New("recording contains no VP8 video frames")
	// ErrOutputLimitExceeded is returned when the muxed WebM stream exceeds
	// Options.MaxOutputBytes.
	ErrOutputLimitExceeded = errors.New("webm output exceeds configured byte limit")
	// ErrFrameLimitExceeded is returned when the recording exceeds Options.MaxFrames.
	ErrFrameLimitExceeded = errors.New("webm output exceeds configured frame limit")
)

// Options bounds memory, CPU, and output size during streaming WebM export.
type Options struct {
	MaxFrameBytes  int
	MaxOutputBytes int64
	MaxFrames      int
}

func (o Options) normalized() Options {
	if o.MaxFrameBytes <= 0 {
		o.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if o.MaxOutputBytes <= 0 {
		o.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if o.MaxFrames <= 0 {
		o.MaxFrames = DefaultMaxFrames
	}
	return o
}

// Stats summarizes one completed streaming WebM remux operation.
type Stats struct {
	FramesWritten int
	Keyframes     int
	Width         int
	Height        int
	DurationMS    uint64
	BytesWritten  int64
}

type recordedEventEnvelope struct {
	Type    string          `json:"type"`
	At      time.Time       `json:"at"`
	Payload []byte          `json:"payload,omitempty"`
	Media   *mediaDimPolicy `json:"media,omitempty"`
	Video   *mediaDimPolicy `json:"video,omitempty"`
}

type mediaDimPolicy struct {
	Width  int `json:"width"`
	Height int `json:"height"`
}

// RemuxSegments streams Product recording segments (NDJSON lines containing
// DesktopLive `video.rtp` or BrowserLive `media.rtp` events) into a standard
// VP8 WebM container written directly to dst with O(1) frame memory.
func RemuxSegments(ctx context.Context, segments [][]byte, dst io.Writer, opts Options) (Stats, error) {
	if ctx == nil {
		return Stats{}, errors.New("context is required")
	}
	if dst == nil {
		return Stats{}, errors.New("destination writer is required")
	}
	cfg := opts.normalized()
	lw := &limitedWriter{w: dst, max: cfg.MaxOutputBytes}
	m := &vp8WebMMuxer{
		dst:    lw,
		cfg:    cfg,
		width:  DefaultWidth,
		height: DefaultHeight,
	}

	for _, seg := range segments {
		if err := ctx.Err(); err != nil {
			return m.stats(lw.written), err
		}
		if len(seg) == 0 {
			continue
		}
		scanner := bufio.NewScanner(bytes.NewReader(seg))
		scanner.Buffer(make([]byte, 0, 64<<10), 2<<20)
		for scanner.Scan() {
			if err := ctx.Err(); err != nil {
				return m.stats(lw.written), err
			}
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var ev recordedEventEnvelope
			if err := json.Unmarshal(line, &ev); err != nil {
				// Skip non-JSON or corrupted lines safely instead of crashing export.
				continue
			}
			if err := m.handleEvent(ev); err != nil {
				return m.stats(lw.written), err
			}
		}
		if err := scanner.Err(); err != nil {
			return m.stats(lw.written), fmt.Errorf("scan recording segment: %w", err)
		}
	}

	if m.frames == 0 {
		return m.stats(lw.written), ErrNoVideoFrames
	}
	return m.stats(lw.written), nil
}

type vp8WebMMuxer struct {
	dst io.Writer
	cfg Options

	width  int
	height int

	headerWritten bool
	hasCluster    bool
	clusterTS     uint64

	hasBaseTS     bool
	prevRTPTS     uint32
	accumTicks    uint64
	baseEventTime time.Time
	lastTSMS      uint64

	inFrame   bool
	frameTS   uint32
	frameTime time.Time
	frameBuf  bytes.Buffer

	seenKeyframe bool
	frames       int
	keyframes    int
}

func (m *vp8WebMMuxer) stats(bytesWritten int64) Stats {
	return Stats{
		FramesWritten: m.frames,
		Keyframes:     m.keyframes,
		Width:         m.width,
		Height:        m.height,
		DurationMS:    m.lastTSMS,
		BytesWritten:  bytesWritten,
	}
}

func (m *vp8WebMMuxer) handleEvent(ev recordedEventEnvelope) error {
	switch ev.Type {
	case "stream.start", "stream.resize", "stream.configure":
		if ev.Media != nil && ev.Media.Width > 0 && ev.Media.Height > 0 {
			if !m.headerWritten {
				m.width, m.height = ev.Media.Width, ev.Media.Height
			}
		}
		if ev.Video != nil && ev.Video.Width > 0 && ev.Video.Height > 0 {
			if !m.headerWritten {
				m.width, m.height = ev.Video.Width, ev.Video.Height
			}
		}
		return nil
	case "video.rtp", "media.rtp":
		if len(ev.Payload) == 0 {
			return nil
		}
		return m.handleRTP(ev.Payload, ev.At)
	default:
		return nil
	}
}

func (m *vp8WebMMuxer) handleRTP(raw []byte, at time.Time) error {
	var pkt rtp.Packet
	if err := pkt.Unmarshal(raw); err != nil {
		return nil
	}
	if len(pkt.Payload) == 0 {
		return nil
	}
	var vp8 codecs.VP8Packet
	payload, err := vp8.Unmarshal(pkt.Payload)
	if err != nil || len(payload) == 0 {
		return nil
	}

	if vp8.S == 1 && vp8.PID == 0 {
		m.frameBuf.Reset()
		m.inFrame = true
		m.frameTS = pkt.Timestamp
		m.frameTime = at
	} else if !m.inFrame || pkt.Timestamp != m.frameTS {
		// Drop orphaned continuation packets until the next clean frame start.
		m.inFrame = false
		m.frameBuf.Reset()
		return nil
	}

	if m.frameBuf.Len()+len(payload) > m.cfg.MaxFrameBytes {
		// Drop oversized frame to protect memory.
		m.inFrame = false
		m.frameBuf.Reset()
		return nil
	}
	_, _ = m.frameBuf.Write(payload)

	if !pkt.Marker {
		return nil
	}

	frame := m.frameBuf.Bytes()
	m.inFrame = false
	if len(frame) < 3 {
		m.frameBuf.Reset()
		return nil
	}
	err = m.emitFrame(frame, m.frameTS, m.frameTime)
	m.frameBuf.Reset()
	return err
}

func (m *vp8WebMMuxer) emitFrame(frame []byte, rtpTS uint32, at time.Time) error {
	isKeyframe := (frame[0] & 0x01) == 0
	if !m.seenKeyframe {
		if !isKeyframe {
			// Skip leading inter-frames so playback begins cleanly on a keyframe.
			return nil
		}
		if w, h, ok := parseVP8KeyframeDimensions(frame); ok {
			m.width, m.height = w, h
		}
		m.seenKeyframe = true
	}

	if m.frames >= m.cfg.MaxFrames {
		return ErrFrameLimitExceeded
	}

	tsMS := m.computeTimestampMS(rtpTS, at)
	if !m.headerWritten {
		if err := writeWebMHeader(m.dst, uint64(m.width), uint64(m.height)); err != nil {
			return err
		}
		m.headerWritten = true
	}

	needNewCluster := !m.hasCluster ||
		(tsMS-m.clusterTS) >= maxSimpleBlockOffsetMS ||
		(isKeyframe && (tsMS-m.clusterTS) >= maxClusterSpanMillis) ||
		(isKeyframe && m.frames > 0)
	if needNewCluster {
		if err := writeClusterHeader(m.dst, tsMS); err != nil {
			return err
		}
		m.clusterTS = tsMS
		m.hasCluster = true
	}

	relMS := int16(tsMS - m.clusterTS)
	if err := writeSimpleBlock(m.dst, 1, relMS, isKeyframe, frame); err != nil {
		return err
	}

	m.frames++
	if isKeyframe {
		m.keyframes++
	}
	return nil
}

func (m *vp8WebMMuxer) computeTimestampMS(rtpTS uint32, at time.Time) uint64 {
	if !m.hasBaseTS {
		m.hasBaseTS = true
		m.prevRTPTS = rtpTS
		m.accumTicks = 0
		m.baseEventTime = at
		m.lastTSMS = 0
		return 0
	}
	// Signed 32-bit delta handles both 32-bit wrap-around and out-of-order
	// packets safely (a slightly older packet never causes a 13-hour wrap jump).
	if delta := int32(rtpTS - m.prevRTPTS); delta > 0 {
		m.accumTicks += uint64(delta)
		m.prevRTPTS = rtpTS
	}
	tsMS := m.accumTicks * 1000 / vp8ClockHz
	// If RTP timestamps stayed flat (e.g. synthetic tests), fall back to event timestamps.
	if tsMS == 0 && !at.IsZero() && !m.baseEventTime.IsZero() && at.After(m.baseEventTime) {
		tsMS = uint64(at.Sub(m.baseEventTime).Milliseconds())
	}
	if tsMS < m.lastTSMS {
		tsMS = m.lastTSMS
	}
	m.lastTSMS = tsMS
	return tsMS
}

// parseVP8KeyframeDimensions extracts width and height from an RFC 6386 VP8
// keyframe uncompressed data chunk (3-byte frame tag + 0x9d 0x01 0x2a sync code).
func parseVP8KeyframeDimensions(frame []byte) (int, int, bool) {
	if len(frame) < 10 || (frame[0]&0x01) != 0 {
		return 0, 0, false
	}
	if frame[3] != 0x9d || frame[4] != 0x01 || frame[5] != 0x2a {
		return 0, 0, false
	}
	w := int(binary.LittleEndian.Uint16(frame[6:8]) & 0x3fff)
	h := int(binary.LittleEndian.Uint16(frame[8:10]) & 0x3fff)
	if w <= 0 || h <= 0 {
		return 0, 0, false
	}
	return w, h, true
}

// --- Minimal EBML / WebM wire encoder ---

var unknownEBMLSize = []byte{0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}

func writeWebMHeader(w io.Writer, width, height uint64) error {
	var ebmlBody bytes.Buffer
	appendUintElem(&ebmlBody, []byte{0x42, 0x86}, 1)     // EBMLVersion
	appendUintElem(&ebmlBody, []byte{0x42, 0xF7}, 1)     // EBMLReadVersion
	appendUintElem(&ebmlBody, []byte{0x42, 0xF2}, 4)     // EBMLMaxIDLength
	appendUintElem(&ebmlBody, []byte{0x42, 0xF3}, 8)     // EBMLMaxSizeLength
	appendStrElem(&ebmlBody, []byte{0x42, 0x82}, "webm") // DocType
	appendUintElem(&ebmlBody, []byte{0x42, 0x87}, 2)     // DocTypeVersion
	appendUintElem(&ebmlBody, []byte{0x42, 0x85}, 2)     // DocTypeReadVersion

	var infoBody bytes.Buffer
	appendUintElem(&infoBody, []byte{0x2A, 0xD7, 0xB1}, 1000000) // TimestampScale = 1ms
	appendStrElem(&infoBody, []byte{0x4D, 0x80}, "sandbox-recordingwebm")
	appendStrElem(&infoBody, []byte{0x57, 0x41}, "sandbox")

	var videoBody bytes.Buffer
	appendUintElem(&videoBody, []byte{0xB0}, width)  // PixelWidth
	appendUintElem(&videoBody, []byte{0xBA}, height) // PixelHeight

	var trackEntry bytes.Buffer
	appendUintElem(&trackEntry, []byte{0xD7}, 1)       // TrackNumber
	appendUintElem(&trackEntry, []byte{0x73, 0xC5}, 1) // TrackUID
	appendUintElem(&trackEntry, []byte{0x83}, 1)       // TrackType = video
	appendStrElem(&trackEntry, []byte{0x86}, "V_VP8")  // CodecID
	appendMasterElem(&trackEntry, []byte{0xE0}, videoBody.Bytes())

	var tracksBody bytes.Buffer
	appendMasterElem(&tracksBody, []byte{0xAE}, trackEntry.Bytes())

	var out bytes.Buffer
	appendMasterElem(&out, []byte{0x1A, 0x45, 0xDF, 0xA3}, ebmlBody.Bytes()) // EBML
	out.Write([]byte{0x18, 0x53, 0x80, 0x67})                                // Segment
	out.Write(unknownEBMLSize)
	appendMasterElem(&out, []byte{0x15, 0x49, 0xA9, 0x66}, infoBody.Bytes())   // Info
	appendMasterElem(&out, []byte{0x16, 0x54, 0xAE, 0x6B}, tracksBody.Bytes()) // Tracks

	_, err := w.Write(out.Bytes())
	return err
}

func writeClusterHeader(w io.Writer, timestampMS uint64) error {
	var out bytes.Buffer
	out.Write([]byte{0x1F, 0x43, 0xB6, 0x75}) // Cluster
	out.Write(unknownEBMLSize)
	appendUintElem(&out, []byte{0xE7}, timestampMS) // Timestamp
	_, err := w.Write(out.Bytes())
	return err
}

func writeSimpleBlock(w io.Writer, trackNum uint8, relTimestamp int16, keyframe bool, payload []byte) error {
	blockSize := uint64(4 + len(payload))
	var header [16]byte
	n := 0
	header[n] = 0xA3 // SimpleBlock
	n++
	n += encodeVINT(header[n:], blockSize)
	header[n] = 0x80 | (trackNum & 0x7F)
	n++
	binary.BigEndian.PutUint16(header[n:n+2], uint16(relTimestamp))
	n += 2
	if keyframe {
		header[n] = 0x80
	} else {
		header[n] = 0x00
	}
	n++
	if _, err := w.Write(header[:n]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func appendMasterElem(buf *bytes.Buffer, id, body []byte) {
	buf.Write(id)
	var sz [8]byte
	n := encodeVINT(sz[:], uint64(len(body)))
	buf.Write(sz[:n])
	buf.Write(body)
}

func appendStrElem(buf *bytes.Buffer, id []byte, value string) {
	appendMasterElem(buf, id, []byte(value))
}

func appendUintElem(buf *bytes.Buffer, id []byte, value uint64) {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], value)
	start := 0
	for start < 7 && raw[start] == 0 {
		start++
	}
	appendMasterElem(buf, id, raw[start:])
}

func encodeVINT(dst []byte, value uint64) int {
	for width := 1; width <= 8; width++ {
		maxVal := (uint64(1) << (7 * width)) - 2 // reserve all-1s for unknown size
		if value <= maxVal {
			for i := width - 1; i >= 0; i-- {
				dst[i] = byte(value & 0xFF)
				value >>= 8
			}
			dst[0] |= byte(1 << (8 - width))
			return width
		}
	}
	// Unreachable for bounded frame sizes.
	copy(dst[:8], unknownEBMLSize)
	return 8
}

type limitedWriter struct {
	w       io.Writer
	max     int64
	written int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.written+int64(len(p)) > l.max {
		return 0, ErrOutputLimitExceeded
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}
