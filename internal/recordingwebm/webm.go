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
	// MuxerVersion identifies the WebM container/validation format for cache keys.
	// Bump whenever output or frame-validation semantics change.
	MuxerVersion = "v5"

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
	DroppedFrames int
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

// StreamMuxer incrementally remuxes Product recording segments into a VP8 WebM
// stream with O(1) in-flight frame memory.
type StreamMuxer struct {
	lw         *limitedWriter
	m          *vp8WebMMuxer
	scannerBuf []byte
}

// NewStreamMuxer initializes a streaming VP8 RTP-to-WebM muxer writing to dst.
func NewStreamMuxer(dst io.Writer, opts Options) (*StreamMuxer, error) {
	if dst == nil {
		return nil, errors.New("destination writer is required")
	}
	cfg := opts.normalized()
	lw := &limitedWriter{w: dst, max: cfg.MaxOutputBytes}
	m := &vp8WebMMuxer{
		dst:          lw,
		cfg:          cfg,
		width:        DefaultWidth,
		height:       DefaultHeight,
		needKeyframe: true,
	}
	return &StreamMuxer{
		lw:         lw,
		m:          m,
		scannerBuf: make([]byte, 0, 64<<10),
	}, nil
}

// WriteSegment processes one NDJSON recording segment and writes any completed
// WebM clusters/frames directly to the destination writer.
func (s *StreamMuxer) WriteSegment(ctx context.Context, seg []byte) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(seg) == 0 {
		return nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(seg))
	scanner.Buffer(s.scannerBuf, 2<<20)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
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
		if err := s.m.handleEvent(ev); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan recording segment: %w", err)
	}
	return nil
}

// Stats returns the current muxer statistics.
func (s *StreamMuxer) Stats() Stats {
	return s.m.stats(s.lw.written)
}

// Finish completes the stream and returns ErrNoVideoFrames if no valid VP8
// frames were emitted.
func (s *StreamMuxer) Finish() (Stats, error) {
	stats := s.m.stats(s.lw.written)
	if s.m.frames == 0 {
		return stats, ErrNoVideoFrames
	}
	return stats, nil
}

// RemuxSegments streams Product recording segments (NDJSON lines containing
// DesktopLive `video.rtp` or BrowserLive `media.rtp` events) into a standard
// VP8 WebM container written directly to dst with O(1) frame memory.
func RemuxSegments(ctx context.Context, segments [][]byte, dst io.Writer, opts Options) (Stats, error) {
	if ctx == nil {
		return Stats{}, errors.New("context is required")
	}
	sm, err := NewStreamMuxer(dst, opts)
	if err != nil {
		return Stats{}, err
	}
	for _, seg := range segments {
		if err := sm.WriteSegment(ctx, seg); err != nil {
			return sm.Stats(), err
		}
	}
	return sm.Finish()
}

type ssrcState struct {
	hasEmitted   bool
	lastStartSeq uint16
	lastEndSeq   uint16
	lastRTPTS    uint32
}

type vp8WebMMuxer struct {
	dst *limitedWriter
	cfg Options

	width  int
	height int

	headerWritten bool
	hasCluster    bool
	clusterTS     uint64

	hasBaseTS      bool
	prevRTPTS      uint32
	accumTicks     uint64
	baseTSMSOffset uint64
	baseEventTime  time.Time
	lastEventTime  time.Time
	lastTSMS       uint64

	hasStreamSSRC     bool
	streamSSRC        uint32
	recentSSRCs       map[uint32]ssrcState
	recentSSRCOrder   []uint32
	hasLastFrameSeq   bool
	lastFrameEndSeq   uint16
	hasLastEmittedSeq bool
	lastEmittedSeq    uint16

	ignoringDup     bool
	ignoringDupSSRC uint32
	ignoringDupTS   uint32

	candInFrame  bool
	candSSRC     uint32
	candStartSeq uint16
	candSeq      uint16
	candTS       uint32
	candTime     time.Time
	candBuf      bytes.Buffer

	inFrame       bool
	frameSSRC     uint32
	frameStartSeq uint16
	frameSeq      uint16
	frameTS       uint32
	frameTime     time.Time
	frameBuf      bytes.Buffer

	seenKeyframe  bool
	needKeyframe  bool
	frames        int
	keyframes     int
	droppedFrames int
}

const maxRecentSSRCs = 16

func (m *vp8WebMMuxer) recordSSRCState(ssrc uint32, st ssrcState) {
	if m.recentSSRCs == nil {
		m.recentSSRCs = make(map[uint32]ssrcState, 4)
	}
	if _, exists := m.recentSSRCs[ssrc]; !exists {
		if len(m.recentSSRCOrder) >= maxRecentSSRCs {
			evict := m.recentSSRCOrder[0]
			m.recentSSRCOrder = m.recentSSRCOrder[1:]
			delete(m.recentSSRCs, evict)
		}
		m.recentSSRCOrder = append(m.recentSSRCOrder, ssrc)
	}
	m.recentSSRCs[ssrc] = st
}

func (m *vp8WebMMuxer) stats(bytesWritten int64) Stats {
	return Stats{
		FramesWritten: m.frames,
		Keyframes:     m.keyframes,
		DroppedFrames: m.droppedFrames,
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

	isStart := vp8.S == 1 && vp8.PID == 0

	// Skip continuation packets of an already-dropped duplicate/retransmitted frame
	// without disturbing the active stream's reference chain or sequence tracking.
	if !isStart && m.ignoringDup && pkt.SSRC == m.ignoringDupSSRC && pkt.Timestamp == m.ignoringDupTS {
		if pkt.Marker {
			m.ignoringDup = false
		}
		return nil
	}

	if isStart {
		if st, seen := m.recentSSRCs[pkt.SSRC]; seen && st.hasEmitted {
			if m.hasStreamSSRC && pkt.SSRC != m.streamSSRC {
				// Reject retransmitted or older keyframes from a previously seen
				// inactive SSRC so they cannot hijack the active stream.
				if int32(pkt.Timestamp-st.lastRTPTS) <= 0 {
					m.droppedFrames++
					if !pkt.Marker {
						m.ignoringDup = true
						m.ignoringDupSSRC = pkt.SSRC
						m.ignoringDupTS = pkt.Timestamp
					}
					return nil
				}
			} else if int32(pkt.Timestamp-st.lastRTPTS) <= 0 && int16(pkt.SequenceNumber-st.lastEndSeq) <= 0 {
				// Duplicate or delayed retransmission of an already-emitted frame on the
				// active stream (both RTP timestamp and sequence are at-or-before the
				// last emitted frame): drop cleanly while preserving lastFrameEndSeq,
				// needKeyframe, and any in-flight frame so subsequent inter-frames stay intact.
				m.droppedFrames++
				if !pkt.Marker {
					m.ignoringDup = true
					m.ignoringDupSSRC = pkt.SSRC
					m.ignoringDupTS = pkt.Timestamp
				}
				return nil
			}
		}
		m.ignoringDup = false

		if m.hasStreamSSRC && pkt.SSRC != m.streamSSRC {
			// Assemble a foreign-SSRC switch candidate separately and commit the
			// switch ONLY after the keyframe completes and passes VP8 validation.
			if (payload[0] & 0x01) != 0 {
				m.droppedFrames++
				return nil
			}
			m.candBuf.Reset()
			m.candInFrame = true
			m.candSSRC = pkt.SSRC
			m.candStartSeq = pkt.SequenceNumber
			m.candSeq = pkt.SequenceNumber
			m.candTS = pkt.Timestamp
			m.candTime = at
			return m.appendCandidatePayload(payload, pkt.Marker)
		}

		if m.candInFrame {
			m.candInFrame = false
			m.candBuf.Reset()
		}
		if m.inFrame {
			// Previous frame never saw its RTP Marker packet; drop it and wait
			// for a clean keyframe so inter-frames do not reference missing data.
			m.droppedFrames++
			m.needKeyframe = true
		}
		if !m.hasStreamSSRC {
			m.hasStreamSSRC = true
			m.streamSSRC = pkt.SSRC
		} else if m.hasLastFrameSeq && pkt.SequenceNumber != m.lastFrameEndSeq+1 {
			// Cross-frame RTP sequence gap detected (one or more packets or an entire
			// reference frame was lost); require a validated keyframe before emitting
			// any subsequent inter-frames.
			m.needKeyframe = true
		}
		m.frameBuf.Reset()
		m.inFrame = true
		m.frameSSRC = pkt.SSRC
		m.frameStartSeq = pkt.SequenceNumber
		m.frameSeq = pkt.SequenceNumber
		m.frameTS = pkt.Timestamp
		m.frameTime = at
	} else {
		if m.candInFrame && pkt.SSRC == m.candSSRC {
			if pkt.Timestamp != m.candTS || pkt.SequenceNumber != m.candSeq+1 {
				m.candInFrame = false
				m.candBuf.Reset()
				m.droppedFrames++
				return nil
			}
			m.candSeq = pkt.SequenceNumber
			return m.appendCandidatePayload(payload, pkt.Marker)
		}
		// Delayed continuation/tail packets from a foreign SSRC are ignored
		// without disrupting the active stream's in-flight frame or reference chain.
		if m.hasStreamSSRC && pkt.SSRC != m.streamSSRC {
			m.droppedFrames++
			return nil
		}
		// Stale/retransmitted continuation packets belonging to an already-emitted
		// frame on the active SSRC are dropped without poisoning needKeyframe
		// or aborting an unrelated in-flight frame.
		if st, seen := m.recentSSRCs[pkt.SSRC]; seen && st.hasEmitted &&
			(!m.inFrame || pkt.Timestamp != m.frameTS) &&
			int32(pkt.Timestamp-st.lastRTPTS) <= 0 &&
			int16(pkt.SequenceNumber-st.lastEndSeq) <= 0 {
			m.droppedFrames++
			return nil
		}
		// Enforce strict per-frame SSRC, timestamp, and uint16 RTP sequence continuity
		// so packet loss, duplicates, or intra-frame reordering never emit corrupt VP8.
		if !m.inFrame || pkt.SSRC != m.frameSSRC || pkt.Timestamp != m.frameTS || pkt.SequenceNumber != m.frameSeq+1 {
			m.droppedFrames++
			m.needKeyframe = true
			m.inFrame = false
			m.frameBuf.Reset()
			return nil
		}
		m.frameSeq = pkt.SequenceNumber
	}

	if m.frameBuf.Len()+len(payload) > m.cfg.MaxFrameBytes {
		// Drop oversized frame to protect memory.
		m.inFrame = false
		m.frameBuf.Reset()
		m.droppedFrames++
		m.needKeyframe = true
		return nil
	}
	_, _ = m.frameBuf.Write(payload)

	if !pkt.Marker {
		return nil
	}

	frame := m.frameBuf.Bytes()
	m.inFrame = false
	m.hasLastFrameSeq = true
	m.lastFrameEndSeq = m.frameSeq
	if len(frame) < 3 {
		m.droppedFrames++
		m.needKeyframe = true
		m.frameBuf.Reset()
		return nil
	}
	err = m.emitFrame(frame, m.frameTS, m.frameTime)
	m.frameBuf.Reset()
	return err
}

func (m *vp8WebMMuxer) appendCandidatePayload(payload []byte, marker bool) error {
	if m.candBuf.Len()+len(payload) > m.cfg.MaxFrameBytes {
		m.candInFrame = false
		m.candBuf.Reset()
		m.droppedFrames++
		return nil
	}
	_, _ = m.candBuf.Write(payload)
	if !marker {
		return nil
	}
	candFrame := m.candBuf.Bytes()
	m.candInFrame = false
	if _, _, ok := parseVP8KeyframeDimensions(candFrame); !ok {
		m.candBuf.Reset()
		m.droppedFrames++
		return nil
	}
	// Candidate keyframe is complete and validated: commit SSRC switch.
	if m.inFrame {
		m.droppedFrames++
		m.inFrame = false
		m.frameBuf.Reset()
	}
	m.streamSSRC = m.candSSRC
	m.hasBaseTS = false
	m.hasLastFrameSeq = true
	m.lastFrameEndSeq = m.candSeq
	m.frameStartSeq = m.candStartSeq
	m.hasLastEmittedSeq = false
	m.baseTSMSOffset = m.lastTSMS
	m.needKeyframe = false
	err := m.emitFrame(candFrame, m.candTS, m.candTime)
	m.candBuf.Reset()
	return err
}

func (m *vp8WebMMuxer) emitFrame(frame []byte, rtpTS uint32, at time.Time) error {
	isKeyframe := (frame[0] & 0x01) == 0
	if isKeyframe {
		w, h, ok := parseVP8KeyframeDimensions(frame)
		if !ok {
			// Reject corrupt or truncated keyframes (missing RFC 6386 sync code / dimensions)
			// instead of letting them initialize the WebM header or reset the reference chain.
			m.droppedFrames++
			m.needKeyframe = true
			return nil
		}
		if !m.headerWritten {
			m.width, m.height = w, h
		}
	} else if !m.seenKeyframe || m.needKeyframe {
		// Skip leading or post-corruption inter-frames until a validated keyframe arrives.
		m.droppedFrames++
		return nil
	}

	tsMS, ok := m.computeTimestampMS(rtpTS, at)
	if !ok {
		// Drop late/out-of-order frames instead of writing older pixels forward in time.
		m.droppedFrames++
		return nil
	}

	if isKeyframe {
		m.seenKeyframe = true
		m.needKeyframe = false
	}

	if m.frames >= m.cfg.MaxFrames {
		return ErrFrameLimitExceeded
	}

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
	m.hasLastEmittedSeq = true
	m.lastEmittedSeq = m.frameStartSeq
	m.recordSSRCState(m.streamSSRC, ssrcState{
		hasEmitted:   true,
		lastStartSeq: m.frameStartSeq,
		lastEndSeq:   m.lastFrameEndSeq,
		lastRTPTS:    rtpTS,
	})
	return nil
}

func (m *vp8WebMMuxer) computeTimestampMS(rtpTS uint32, at time.Time) (uint64, bool) {
	if !m.hasBaseTS {
		m.hasBaseTS = true
		m.prevRTPTS = rtpTS
		m.accumTicks = 0
		m.baseEventTime = at
		m.lastEventTime = at
		tsMS := m.baseTSMSOffset
		if tsMS < m.lastTSMS {
			tsMS = m.lastTSMS
		}
		m.lastTSMS = tsMS
		return tsMS, true
	}
	// Signed 32-bit delta handles genuine uint32 wrap-around (0xFFFFFFFF -> 0x00000000)
	// as positive deltas while identifying late/out-of-order frames as negative deltas.
	delta := int32(rtpTS - m.prevRTPTS)
	if delta < 0 {
		return 0, false
	}
	if delta == 0 {
		// Drop duplicate retransmitted frames (identical RTP TS and start sequence,
		// even if event wall-clock increased) as well as same-TS frames on active clocks.
		if m.hasLastEmittedSeq && m.frameStartSeq == m.lastEmittedSeq {
			return 0, false
		}
		if m.accumTicks > 0 || at.IsZero() || m.lastEventTime.IsZero() || !at.After(m.lastEventTime) {
			return 0, false
		}
	}
	if delta > 0 {
		m.accumTicks += uint64(delta)
		m.prevRTPTS = rtpTS
	}
	tsMS := m.baseTSMSOffset + m.accumTicks*1000/vp8ClockHz
	// If RTP timestamps stayed flat (e.g. synthetic tests), fall back to event timestamps.
	if m.accumTicks == 0 && !at.IsZero() && !m.baseEventTime.IsZero() && at.After(m.baseEventTime) {
		tsMS = m.baseTSMSOffset + uint64(at.Sub(m.baseEventTime).Milliseconds())
	}
	if tsMS < m.lastTSMS {
		tsMS = m.lastTSMS
	}
	m.lastTSMS = tsMS
	if !at.IsZero() {
		m.lastEventTime = at
	}
	return tsMS, true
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

func writeSimpleBlock(w *limitedWriter, trackNum uint8, relTimestamp int16, keyframe bool, payload []byte) error {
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
	// Atomically verify byte budget before emitting SimpleBlock header so a limit
	// hit never leaves an incomplete SimpleBlock without its payload.
	if w.written+int64(n+len(payload)) > w.max {
		return ErrOutputLimitExceeded
	}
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
