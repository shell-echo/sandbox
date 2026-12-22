package recordingwebm

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	// DefaultSeekableMaxOutputBytes is the default 512 MiB output ceiling for
	// Composable seekable WebM assembly.
	DefaultSeekableMaxOutputBytes int64 = 512 << 20
	// DefaultSeekableFrameDurationMS is the fallback frame duration when a
	// recording contains only a single frame and no explicit duration was supplied.
	DefaultSeekableFrameDurationMS uint64 = 67

	ebmlIDHeader       uint32 = 0x1A45DFA3
	ebmlIDSegment      uint32 = 0x18538067
	ebmlIDSeekHead     uint32 = 0x114D9B74
	ebmlIDSeek         uint32 = 0x4DBB
	ebmlIDSeekID       uint32 = 0x53AB
	ebmlIDSeekPosition uint32 = 0x53AC
	ebmlIDInfo         uint32 = 0x1549A966
	ebmlIDTimeScale    uint32 = 0x2AD7B1
	ebmlIDDuration     uint32 = 0x4489
	ebmlIDTracks       uint32 = 0x1654AE6B
	ebmlIDTrackEntry   uint32 = 0xAE
	ebmlIDTrackNumber  uint32 = 0xD7
	ebmlIDTrackType    uint32 = 0x83
	ebmlIDCodecID      uint32 = 0x86
	ebmlIDVideo        uint32 = 0xE0
	ebmlIDPixelWidth   uint32 = 0xB0
	ebmlIDPixelHeight  uint32 = 0xBA
	ebmlIDCluster      uint32 = 0x1F43B675
	ebmlIDTimestamp    uint32 = 0xE7
	ebmlIDSimpleBlock  uint32 = 0xA3
	ebmlIDCues         uint32 = 0x1C53BB6B
	ebmlIDCuePoint     uint32 = 0xBB
	ebmlIDCueTime      uint32 = 0xB3
	ebmlIDCueTrackPos  uint32 = 0xB7
	ebmlIDCueTrack     uint32 = 0xF7
	ebmlIDCueClusterP  uint32 = 0xF1
	ebmlIDDocType      uint32 = 0x4282

	maxFixedVINT8Value = (uint64(1) << 56) - 2
	maxVerifyCues      = 200000
	maxVerifyScanBytes = 4 << 20 // max bytes to inspect for Info/Tracks/SeekHead headers
)

var (
	// ErrInvalidSeekableWebM is returned when structural verification of a
	// finalized seekable WebM fails.
	ErrInvalidSeekableWebM = errors.New("invalid seekable webm container")
)

// ParseVP8KeyframeDimensions extracts width and height from an RFC 6386 VP8
// keyframe uncompressed data chunk (3-byte frame tag + 0x9d 0x01 0x2a sync code).
func ParseVP8KeyframeDimensions(frame []byte) (int, int, bool) {
	return parseVP8KeyframeDimensions(frame)
}

// IsVP8Keyframe reports whether frame begins with a valid RFC 6386 VP8 keyframe
// header and sync code.
func IsVP8Keyframe(frame []byte) bool {
	_, _, ok := parseVP8KeyframeDimensions(frame)
	return ok
}

// SeekableOptions bounds memory, frame count, and output size during
// Seekable VP8 WebM assembly.
type SeekableOptions struct {
	MaxFrameBytes  int
	MaxOutputBytes int64
	MaxFrames      int
	MuxingApp      string
	WritingApp     string
}

func (o SeekableOptions) normalized() SeekableOptions {
	if o.MaxFrameBytes <= 0 {
		o.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if o.MaxOutputBytes <= 0 {
		o.MaxOutputBytes = DefaultSeekableMaxOutputBytes
	}
	if o.MaxFrames <= 0 {
		o.MaxFrames = DefaultMaxFrames
	}
	if o.MuxingApp == "" {
		o.MuxingApp = "sandbox-recordingwebm"
	}
	if o.WritingApp == "" {
		o.WritingApp = "sandbox"
	}
	return o
}

// SeekableStats summarizes one finalized Seekable VP8 WebM file.
type SeekableStats struct {
	FramesWritten int
	Keyframes     int
	DroppedFrames int
	CuePoints     int
	Width         int
	Height        int
	DurationMS    uint64
	BytesWritten  int64
}

type cuePoint struct {
	timeMS     uint64
	clusterPos uint64
}

// SeekableWriter assembles raw VP8 frames into a standard, seekable WebM
// container containing SeekHead, Info.Duration, known-size Segment & Clusters,
// and a trailing Cues index using O(1) frame RAM.
type SeekableWriter struct {
	dst io.WriteSeeker
	bw  *bufio.Writer
	cfg SeekableOptions

	pos           int64
	headerWritten bool
	closed        bool

	width  int
	height int

	segmentSizeOff  int64
	segmentDataOff  int64
	seekPosInfoOff  int64
	seekPosTrackOff int64
	seekPosCuesOff  int64
	infoRelPos      uint64
	tracksRelPos    uint64
	durationValOff  int64

	hasCluster     bool
	clusterSizeOff int64
	clusterDataOff int64
	clusterTS      uint64

	cues []cuePoint

	seenKeyframe  bool
	hasLastPTS    bool
	lastPTSMS     uint64
	lastFrameStep uint64
	lastFrameDur  uint64
	frames        int
	keyframes     int
	droppedFrames int
}

// NewSeekableWriter creates a streaming Seekable VP8 WebM writer backed by dst.
func NewSeekableWriter(dst io.WriteSeeker, opts SeekableOptions) (*SeekableWriter, error) {
	if dst == nil {
		return nil, errors.New("destination WriteSeeker is required")
	}
	cfg := opts.normalized()
	return &SeekableWriter{
		dst: dst,
		bw:  bufio.NewWriterSize(dst, 64<<10),
		cfg: cfg,
	}, nil
}

// WriteFrame appends one encoded VP8 frame at media timestamp ptsMS (in
// milliseconds) with optional nominal frame duration frameDurMS. Leading
// inter-frames or corrupt keyframes before the first validated RFC 6386
// keyframe are dropped so the output always starts on a decodable keyframe.
func (w *SeekableWriter) WriteFrame(ptsMS uint64, frameDurMS uint64, frame []byte) error {
	if w.closed {
		return errors.New("seekable webm writer is already closed")
	}
	if len(frame) < 3 {
		w.droppedFrames++
		return nil
	}
	if len(frame) > w.cfg.MaxFrameBytes {
		w.droppedFrames++
		return nil
	}

	isKeyframe := (frame[0] & 0x01) == 0
	if isKeyframe {
		width, height, ok := parseVP8KeyframeDimensions(frame)
		if !ok {
			w.droppedFrames++
			return nil
		}
		if !w.headerWritten {
			w.width = width
			w.height = height
		}
	} else if !w.seenKeyframe {
		w.droppedFrames++
		return nil
	}

	if w.hasLastPTS && ptsMS < w.lastPTSMS {
		// Drop out-of-order late frames rather than writing backward PTS.
		w.droppedFrames++
		return nil
	}
	if w.frames >= w.cfg.MaxFrames {
		return ErrFrameLimitExceeded
	}

	needNewCluster := !w.hasCluster ||
		isKeyframe ||
		(ptsMS-w.clusterTS) >= maxSimpleBlockOffsetMS

	// Pre-flight byte budget check reserving space for header (if first frame),
	// cluster header, SimpleBlock, AND trailing Cues index so Close() never
	// fails with ErrOutputLimitExceeded after frames were already accepted.
	projected := w.pos
	if !w.headerWritten {
		projected += 512 // generous bound for EBML + Segment + SeekHead + Info + Tracks
	}
	if needNewCluster {
		projected += 24 // Cluster ID + 8B VINT + Timestamp elem
	}
	projected += int64(16 + len(frame))
	cuesCount := len(w.cues)
	if needNewCluster && isKeyframe {
		cuesCount++
	}
	projected += int64(16 + cuesCount*32)
	if projected > w.cfg.MaxOutputBytes {
		return ErrOutputLimitExceeded
	}

	if !w.headerWritten {
		if err := w.writeHeader(uint64(w.width), uint64(w.height)); err != nil {
			return err
		}
		w.headerWritten = true
	}

	if needNewCluster {
		if w.hasCluster {
			if err := w.finishCluster(); err != nil {
				return err
			}
		}
		if err := w.startCluster(ptsMS, isKeyframe); err != nil {
			return err
		}
	}

	relMS := int16(ptsMS - w.clusterTS)
	if err := w.writeSimpleBlock(1, relMS, isKeyframe, frame); err != nil {
		return err
	}

	if w.hasLastPTS && ptsMS > w.lastPTSMS {
		w.lastFrameStep = ptsMS - w.lastPTSMS
	}
	w.hasLastPTS = true
	w.lastPTSMS = ptsMS
	if frameDurMS > 0 {
		w.lastFrameDur = frameDurMS
	}
	if isKeyframe {
		w.seenKeyframe = true
		w.keyframes++
	}
	w.frames++
	return nil
}

// Close finalizes the open cluster, appends the trailing Cues index, patches
// Segment size, SeekHead offsets, and Info.Duration in place, and flushes dst.
func (w *SeekableWriter) Close() (SeekableStats, error) {
	if w.closed {
		return w.stats(), nil
	}
	w.closed = true
	if w.frames == 0 || !w.headerWritten {
		return w.stats(), ErrNoVideoFrames
	}
	if w.hasCluster {
		if err := w.finishCluster(); err != nil {
			return w.stats(), err
		}
	}

	cuesRelPos := uint64(w.pos - w.segmentDataOff)
	if err := w.writeCues(); err != nil {
		return w.stats(), err
	}
	if err := w.bw.Flush(); err != nil {
		return w.stats(), err
	}

	endPos := w.pos
	segSize := uint64(endPos - w.segmentDataOff)
	if segSize > maxFixedVINT8Value {
		return w.stats(), ErrOutputLimitExceeded
	}
	durMS := w.computedDurationMS()

	// Patch Segment size (8-byte fixed VINT).
	var segVINT [8]byte
	encodeFixedVINT8(segVINT[:], segSize)
	if err := w.patchAt(w.segmentSizeOff, segVINT[:]); err != nil {
		return w.stats(), err
	}

	// Patch SeekHead 8-byte SeekPosition values (Info, Tracks, Cues).
	var u64Buf [8]byte
	binary.BigEndian.PutUint64(u64Buf[:], w.infoRelPos)
	if err := w.patchAt(w.seekPosInfoOff, u64Buf[:]); err != nil {
		return w.stats(), err
	}
	binary.BigEndian.PutUint64(u64Buf[:], w.tracksRelPos)
	if err := w.patchAt(w.seekPosTrackOff, u64Buf[:]); err != nil {
		return w.stats(), err
	}
	binary.BigEndian.PutUint64(u64Buf[:], cuesRelPos)
	if err := w.patchAt(w.seekPosCuesOff, u64Buf[:]); err != nil {
		return w.stats(), err
	}

	// Patch Info.Duration (8-byte IEEE-754 float64 in ms, matching TimestampScale=1ms).
	binary.BigEndian.PutUint64(u64Buf[:], math.Float64bits(float64(durMS)))
	if err := w.patchAt(w.durationValOff, u64Buf[:]); err != nil {
		return w.stats(), err
	}

	if _, err := w.dst.Seek(endPos, io.SeekStart); err != nil {
		return w.stats(), err
	}
	return w.stats(), nil
}

func (w *SeekableWriter) computedDurationMS() uint64 {
	if w.frames == 0 {
		return 0
	}
	tail := w.lastFrameDur
	if tail == 0 {
		tail = w.lastFrameStep
	}
	if tail == 0 {
		tail = DefaultSeekableFrameDurationMS
	}
	if w.lastPTSMS > math.MaxUint64-tail {
		return math.MaxUint64
	}
	dur := w.lastPTSMS + tail
	if dur == 0 {
		dur = 1
	}
	return dur
}

func (w *SeekableWriter) stats() SeekableStats {
	return SeekableStats{
		FramesWritten: w.frames,
		Keyframes:     w.keyframes,
		DroppedFrames: w.droppedFrames,
		CuePoints:     len(w.cues),
		Width:         w.width,
		Height:        w.height,
		DurationMS:    w.computedDurationMS(),
		BytesWritten:  w.pos,
	}
}

func (w *SeekableWriter) writeBytes(p []byte) error {
	if w.pos+int64(len(p)) > w.cfg.MaxOutputBytes {
		return ErrOutputLimitExceeded
	}
	n, err := w.bw.Write(p)
	w.pos += int64(n)
	return err
}

func (w *SeekableWriter) patchAt(offset int64, data []byte) error {
	if _, err := w.dst.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	n, err := w.dst.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func (w *SeekableWriter) writeHeader(width, height uint64) error {
	// 1. EBML Header
	var ebmlBody bytes.Buffer
	appendUintElem(&ebmlBody, []byte{0x42, 0x86}, 1)     // EBMLVersion
	appendUintElem(&ebmlBody, []byte{0x42, 0xF7}, 1)     // EBMLReadVersion
	appendUintElem(&ebmlBody, []byte{0x42, 0xF2}, 4)     // EBMLMaxIDLength
	appendUintElem(&ebmlBody, []byte{0x42, 0xF3}, 8)     // EBMLMaxSizeLength
	appendStrElem(&ebmlBody, []byte{0x42, 0x82}, "webm") // DocType
	appendUintElem(&ebmlBody, []byte{0x42, 0x87}, 2)     // DocTypeVersion
	appendUintElem(&ebmlBody, []byte{0x42, 0x85}, 2)     // DocTypeReadVersion

	var ebmlHeader bytes.Buffer
	appendMasterElem(&ebmlHeader, []byte{0x1A, 0x45, 0xDF, 0xA3}, ebmlBody.Bytes())
	if err := w.writeBytes(ebmlHeader.Bytes()); err != nil {
		return err
	}

	// 2. Segment ID + 8-byte fixed VINT size placeholder (patched on Close).
	if err := w.writeBytes([]byte{0x18, 0x53, 0x80, 0x67}); err != nil {
		return err
	}
	w.segmentSizeOff = w.pos
	var zeroVINT8 [8]byte
	encodeFixedVINT8(zeroVINT8[:], 0)
	if err := w.writeBytes(zeroVINT8[:]); err != nil {
		return err
	}
	w.segmentDataOff = w.pos

	// 3. Deterministic SeekHead with 3 fixed-width entries: Info, Tracks, Cues.
	// Each Seek entry is:
	//   4D BB <size=18 (0x92)>
	//     53 AB 84 <4-byte target ID>
	//     53 AC 88 <8-byte big-endian uint64 SeekPosition>
	// Total per entry = 2 + 1 + (2+1+4) + (2+1+8) = 21 bytes; 3 entries = 63 bytes.
	// SeekHead header = 4 bytes ID + 1 byte VINT size (0x80|63 = 0xBF).
	var seekHeadBuf bytes.Buffer
	seekHeadStart := w.pos
	var seekBody bytes.Buffer
	writeSeekEntry := func(targetID []byte) int64 {
		// Entry offset relative to seekBody start.
		var entry bytes.Buffer
		entry.Write([]byte{0x53, 0xAB, 0x84})
		entry.Write(targetID)
		entry.Write([]byte{0x53, 0xAC, 0x88})
		valRelInEntry := entry.Len()
		entry.Write(make([]byte, 8))
		entryHeaderStart := seekBody.Len()
		appendMasterElem(&seekBody, []byte{0x4D, 0xBB}, entry.Bytes())
		// Header of Seek master is 2 bytes ID + 1 byte size (entry len = 18).
		return int64(entryHeaderStart + 3 + valRelInEntry)
	}
	relInfoOff := writeSeekEntry([]byte{0x15, 0x49, 0xA9, 0x66})
	relTrackOff := writeSeekEntry([]byte{0x16, 0x54, 0xAE, 0x6B})
	relCuesOff := writeSeekEntry([]byte{0x1C, 0x53, 0xBB, 0x6B})

	appendMasterElem(&seekHeadBuf, []byte{0x11, 0x4D, 0x9B, 0x74}, seekBody.Bytes())
	seekHeadPrefixLen := int64(seekHeadBuf.Len() - seekBody.Len())
	w.seekPosInfoOff = seekHeadStart + seekHeadPrefixLen + relInfoOff
	w.seekPosTrackOff = seekHeadStart + seekHeadPrefixLen + relTrackOff
	w.seekPosCuesOff = seekHeadStart + seekHeadPrefixLen + relCuesOff
	if err := w.writeBytes(seekHeadBuf.Bytes()); err != nil {
		return err
	}

	// 4. Info with TimestampScale=1ms and fixed 8-byte float64 Duration placeholder.
	w.infoRelPos = uint64(w.pos - w.segmentDataOff)
	infoStart := w.pos
	var infoBody bytes.Buffer
	appendUintElem(&infoBody, []byte{0x2A, 0xD7, 0xB1}, 1000000) // TimestampScale = 1ms
	appendStrElem(&infoBody, []byte{0x4D, 0x80}, w.cfg.MuxingApp)
	appendStrElem(&infoBody, []byte{0x57, 0x41}, w.cfg.WritingApp)
	infoBody.Write([]byte{0x44, 0x89, 0x88}) // Duration, 8-byte float64
	durRelInInfoBody := int64(infoBody.Len())
	infoBody.Write(make([]byte, 8))

	var infoBuf bytes.Buffer
	appendMasterElem(&infoBuf, []byte{0x15, 0x49, 0xA9, 0x66}, infoBody.Bytes())
	infoPrefixLen := int64(infoBuf.Len() - infoBody.Len())
	w.durationValOff = infoStart + infoPrefixLen + durRelInInfoBody
	if err := w.writeBytes(infoBuf.Bytes()); err != nil {
		return err
	}

	// 5. Tracks (single V_VP8 video track)
	w.tracksRelPos = uint64(w.pos - w.segmentDataOff)
	var videoBody bytes.Buffer
	appendUintElem(&videoBody, []byte{0xB0}, width)
	appendUintElem(&videoBody, []byte{0xBA}, height)

	var trackEntry bytes.Buffer
	appendUintElem(&trackEntry, []byte{0xD7}, 1)       // TrackNumber = 1
	appendUintElem(&trackEntry, []byte{0x73, 0xC5}, 1) // TrackUID = 1
	appendUintElem(&trackEntry, []byte{0x83}, 1)       // TrackType = video
	appendStrElem(&trackEntry, []byte{0x86}, "V_VP8")  // CodecID
	appendMasterElem(&trackEntry, []byte{0xE0}, videoBody.Bytes())

	var tracksBody bytes.Buffer
	appendMasterElem(&tracksBody, []byte{0xAE}, trackEntry.Bytes())

	var tracksBuf bytes.Buffer
	appendMasterElem(&tracksBuf, []byte{0x16, 0x54, 0xAE, 0x6B}, tracksBody.Bytes())
	return w.writeBytes(tracksBuf.Bytes())
}

func (w *SeekableWriter) startCluster(timestampMS uint64, recordCue bool) error {
	clusterRelPos := uint64(w.pos - w.segmentDataOff)
	if err := w.writeBytes([]byte{0x1F, 0x43, 0xB6, 0x75}); err != nil {
		return err
	}
	w.clusterSizeOff = w.pos
	var zeroVINT8 [8]byte
	encodeFixedVINT8(zeroVINT8[:], 0)
	if err := w.writeBytes(zeroVINT8[:]); err != nil {
		return err
	}
	w.clusterDataOff = w.pos
	w.clusterTS = timestampMS
	w.hasCluster = true

	var tsBuf bytes.Buffer
	appendUintElem(&tsBuf, []byte{0xE7}, timestampMS)
	if err := w.writeBytes(tsBuf.Bytes()); err != nil {
		return err
	}
	if recordCue {
		w.cues = append(w.cues, cuePoint{
			timeMS:     timestampMS,
			clusterPos: clusterRelPos,
		})
	}
	return nil
}

func (w *SeekableWriter) finishCluster() error {
	if !w.hasCluster {
		return nil
	}
	if err := w.bw.Flush(); err != nil {
		return err
	}
	endPos := w.pos
	clusterSize := uint64(endPos - w.clusterDataOff)
	if clusterSize > maxFixedVINT8Value {
		return ErrOutputLimitExceeded
	}
	var sz [8]byte
	encodeFixedVINT8(sz[:], clusterSize)
	if err := w.patchAt(w.clusterSizeOff, sz[:]); err != nil {
		return err
	}
	if _, err := w.dst.Seek(endPos, io.SeekStart); err != nil {
		return err
	}
	w.hasCluster = false
	return nil
}

func (w *SeekableWriter) writeSimpleBlock(trackNum uint8, relTimestamp int16, keyframe bool, payload []byte) error {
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
	if w.pos+int64(n+len(payload)) > w.cfg.MaxOutputBytes {
		return ErrOutputLimitExceeded
	}
	if err := w.writeBytes(header[:n]); err != nil {
		return err
	}
	return w.writeBytes(payload)
}

func (w *SeekableWriter) writeCues() error {
	var cuesBody bytes.Buffer
	for _, cp := range w.cues {
		var trackPos bytes.Buffer
		appendUintElem(&trackPos, []byte{0xF7}, 1)             // CueTrack = 1
		appendUintElem(&trackPos, []byte{0xF1}, cp.clusterPos) // CueClusterPosition

		var pointBody bytes.Buffer
		appendUintElem(&pointBody, []byte{0xB3}, cp.timeMS)
		appendMasterElem(&pointBody, []byte{0xB7}, trackPos.Bytes())
		appendMasterElem(&cuesBody, []byte{0xBB}, pointBody.Bytes())
	}
	var out bytes.Buffer
	appendMasterElem(&out, []byte{0x1C, 0x53, 0xBB, 0x6B}, cuesBody.Bytes())
	return w.writeBytes(out.Bytes())
}

func encodeFixedVINT8(dst []byte, value uint64) {
	dst[0] = 0x01
	dst[1] = byte(value >> 48)
	dst[2] = byte(value >> 40)
	dst[3] = byte(value >> 32)
	dst[4] = byte(value >> 24)
	dst[5] = byte(value >> 16)
	dst[6] = byte(value >> 8)
	dst[7] = byte(value)
}

// SeekableVerification summarizes verified structural properties of a finalized
// Seekable VP8 WebM file.
type SeekableVerification struct {
	Width      int
	Height     int
	DurationMS uint64
	CuePoints  int
	SizeBytes  int64
}

// VerifySeekableWebM performs streaming O(1)-RAM structural validation of a
// finalized WebM file: EBML DocType="webm", known-size Segment, SeekHead
// entries for Info/Tracks/Cues, Info.Duration > 0, V_VP8 track dimensions,
// trailing Cues index, and decodable RFC 6386 VP8 keyframes at every CuePoint.
func VerifySeekableWebM(r io.ReadSeeker, size int64) (SeekableVerification, error) {
	if r == nil || size <= 0 {
		return SeekableVerification{}, fmt.Errorf("%w: empty video file", ErrInvalidSeekableWebM)
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return SeekableVerification{}, fmt.Errorf("%w: seek start: %v", ErrInvalidSeekableWebM, err)
	}

	// 1. EBML Header
	id, elemSize, unknown, err := readElementHeader(r)
	if err != nil || id != ebmlIDHeader || unknown || elemSize == 0 || elemSize > 4096 {
		return SeekableVerification{}, fmt.Errorf("%w: invalid EBML header", ErrInvalidSeekableWebM)
	}
	ebmlBuf := make([]byte, elemSize)
	if _, err := io.ReadFull(r, ebmlBuf); err != nil {
		return SeekableVerification{}, fmt.Errorf("%w: truncated EBML header", ErrInvalidSeekableWebM)
	}
	if !verifyEBMLDocTypeWebM(ebmlBuf) {
		return SeekableVerification{}, fmt.Errorf("%w: missing webm DocType", ErrInvalidSeekableWebM)
	}

	// 2. Segment Header (must have known size matching EOF)
	id, segSize, unknown, err := readElementHeader(r)
	if err != nil || id != ebmlIDSegment || unknown {
		return SeekableVerification{}, fmt.Errorf("%w: Segment must have known size", ErrInvalidSeekableWebM)
	}
	segDataOff, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return SeekableVerification{}, fmt.Errorf("%w: tell segment start: %v", ErrInvalidSeekableWebM, err)
	}
	if segDataOff+int64(segSize) != size {
		return SeekableVerification{}, fmt.Errorf("%w: Segment size %d does not match file size %d", ErrInvalidSeekableWebM, segDataOff+int64(segSize), size)
	}

	// 3. First child inside Segment must be SeekHead
	id, shSize, unknown, err := readElementHeader(r)
	if err != nil || id != ebmlIDSeekHead || unknown || shSize == 0 || shSize > 64<<10 {
		return SeekableVerification{}, fmt.Errorf("%w: missing SeekHead", ErrInvalidSeekableWebM)
	}
	shBuf := make([]byte, shSize)
	if _, err := io.ReadFull(r, shBuf); err != nil {
		return SeekableVerification{}, fmt.Errorf("%w: truncated SeekHead", ErrInvalidSeekableWebM)
	}
	seekTargets, err := parseSeekHead(shBuf)
	if err != nil {
		return SeekableVerification{}, err
	}
	infoPos, okInfo := seekTargets[ebmlIDInfo]
	tracksPos, okTracks := seekTargets[ebmlIDTracks]
	cuesPos, okCues := seekTargets[ebmlIDCues]
	if !okInfo || !okTracks || !okCues {
		return SeekableVerification{}, fmt.Errorf("%w: SeekHead missing Info/Tracks/Cues entries", ErrInvalidSeekableWebM)
	}

	// 4. Verify Info at SeekHead offset
	infoBytes, err := readElementAt(r, segDataOff, segSize, infoPos, ebmlIDInfo, maxVerifyScanBytes)
	if err != nil {
		return SeekableVerification{}, err
	}
	timeScale, durationMS, err := parseInfo(infoBytes)
	if err != nil || timeScale == 0 || durationMS == 0 {
		return SeekableVerification{}, fmt.Errorf("%w: invalid Info.Duration or TimestampScale", ErrInvalidSeekableWebM)
	}

	// 5. Verify Tracks at SeekHead offset
	tracksBytes, err := readElementAt(r, segDataOff, segSize, tracksPos, ebmlIDTracks, maxVerifyScanBytes)
	if err != nil {
		return SeekableVerification{}, err
	}
	trackNum, width, height, err := parseVP8Tracks(tracksBytes)
	if err != nil || trackNum != 1 || width <= 0 || height <= 0 {
		return SeekableVerification{}, fmt.Errorf("%w: invalid V_VP8 track metadata", ErrInvalidSeekableWebM)
	}

	// 6. Verify Cues at SeekHead offset
	cuesBytes, err := readElementAt(r, segDataOff, segSize, cuesPos, ebmlIDCues, 16<<20)
	if err != nil {
		return SeekableVerification{}, err
	}
	cues, err := parseCues(cuesBytes, trackNum)
	if err != nil || len(cues) == 0 {
		return SeekableVerification{}, fmt.Errorf("%w: Cues must contain at least one CuePoint", ErrInvalidSeekableWebM)
	}

	// 7. Verify every CuePoint seeks to a valid bounded Cluster before Cues,
	// starting with a decodable VP8 keyframe on track 1 with matching dimensions,
	// and validate every SimpleBlock inside the Cluster stays within bounds.
	var prevTime uint64
	for i, cp := range cues {
		if i > 0 && cp.timeMS < prevTime {
			return SeekableVerification{}, fmt.Errorf("%w: non-monotonic CueTime at index %d", ErrInvalidSeekableWebM, i)
		}
		if cp.timeMS > durationMS {
			return SeekableVerification{}, fmt.Errorf("%w: CueTime %d exceeds Info.Duration %d", ErrInvalidSeekableWebM, cp.timeMS, durationMS)
		}
		if cp.clusterPos >= cuesPos {
			return SeekableVerification{}, fmt.Errorf("%w: CueClusterPosition %d is not before trailing Cues (%d)", ErrInvalidSeekableWebM, cp.clusterPos, cuesPos)
		}
		prevTime = cp.timeMS
		if err := verifyCueClusterKeyframe(r, segDataOff, segSize, cp, uint8(trackNum), width, height, durationMS, i == 0); err != nil {
			return SeekableVerification{}, err
		}
	}

	return SeekableVerification{
		Width:      width,
		Height:     height,
		DurationMS: durationMS,
		CuePoints:  len(cues),
		SizeBytes:  size,
	}, nil
}

func readElementAt(r io.ReadSeeker, segDataOff int64, segSize uint64, relPos uint64, expectedID uint32, maxLen uint64) ([]byte, error) {
	if relPos >= segSize {
		return nil, fmt.Errorf("%w: seek offset out of segment bounds", ErrInvalidSeekableWebM)
	}
	if _, err := r.Seek(segDataOff+int64(relPos), io.SeekStart); err != nil {
		return nil, fmt.Errorf("%w: seek element: %v", ErrInvalidSeekableWebM, err)
	}
	id, sz, unknown, err := readElementHeader(r)
	if err != nil || id != expectedID || unknown || sz == 0 || sz > maxLen {
		return nil, fmt.Errorf("%w: element 0x%X invalid at offset %d", ErrInvalidSeekableWebM, expectedID, relPos)
	}
	dataStart, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, fmt.Errorf("%w: tell element data start: %v", ErrInvalidSeekableWebM, err)
	}
	if dataStart < segDataOff || uint64(dataStart-segDataOff)+sz > segSize {
		return nil, fmt.Errorf("%w: element 0x%X extends past segment", ErrInvalidSeekableWebM, expectedID)
	}
	buf := make([]byte, sz)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("%w: truncated element 0x%X", ErrInvalidSeekableWebM, expectedID)
	}
	return buf, nil
}

func verifyCueClusterKeyframe(
	r io.ReadSeeker,
	segDataOff int64,
	segSize uint64,
	cp cuePoint,
	expectedTrack uint8,
	expectedW, expectedH int,
	durationMS uint64,
	requireFirstKeyframe bool,
) error {
	if cp.clusterPos >= segSize {
		return fmt.Errorf("%w: CueClusterPosition %d out of bounds", ErrInvalidSeekableWebM, cp.clusterPos)
	}
	if _, err := r.Seek(segDataOff+int64(cp.clusterPos), io.SeekStart); err != nil {
		return fmt.Errorf("%w: seek cue cluster: %v", ErrInvalidSeekableWebM, err)
	}
	id, clusterSize, unknown, err := readElementHeader(r)
	if err != nil || id != ebmlIDCluster || unknown || clusterSize == 0 {
		return fmt.Errorf("%w: CueClusterPosition %d does not point to known-size Cluster", ErrInvalidSeekableWebM, cp.clusterPos)
	}
	clusterStart, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if clusterStart < segDataOff || uint64(clusterStart-segDataOff)+clusterSize > segSize {
		return fmt.Errorf("%w: Cluster extends past Segment end", ErrInvalidSeekableWebM)
	}

	// Strictly bound all reads inside this Cluster to clusterSize!
	lr := &io.LimitedReader{R: r, N: int64(clusterSize)}

	// First child: Timestamp
	tsID, tsSize, tsUnk, err := readElementHeader(lr)
	if err != nil || tsID != ebmlIDTimestamp || tsUnk || tsSize == 0 || tsSize > 8 || int64(tsSize) > lr.N {
		return fmt.Errorf("%w: Cluster missing valid Timestamp", ErrInvalidSeekableWebM)
	}
	tsVal, err := readUintBE(lr, int(tsSize))
	if err != nil {
		return err
	}
	if tsVal != cp.timeMS {
		return fmt.Errorf("%w: Cluster Timestamp %d != CueTime %d", ErrInvalidSeekableWebM, tsVal, cp.timeMS)
	}

	// Validate all SimpleBlocks within the Cluster boundary; the first MUST be a
	// track-matching, non-laced, relTS==0 RFC 6386 VP8 keyframe with matching dimensions.
	blockIdx := 0
	for lr.N > 0 {
		sbID, sbSize, sbUnk, err := readElementHeader(lr)
		if err != nil || sbUnk || int64(sbSize) > lr.N {
			return fmt.Errorf("%w: Cluster child element exceeds Cluster boundary", ErrInvalidSeekableWebM)
		}
		if sbID != ebmlIDSimpleBlock {
			if _, err := io.CopyN(io.Discard, lr, int64(sbSize)); err != nil {
				return fmt.Errorf("%w: truncated Cluster child", ErrInvalidSeekableWebM)
			}
			continue
		}
		if sbSize < 7 {
			return fmt.Errorf("%w: SimpleBlock too small (%d bytes)", ErrInvalidSeekableWebM, sbSize)
		}
		var sbHdr [4]byte
		if _, err := io.ReadFull(lr, sbHdr[:]); err != nil {
			return fmt.Errorf("%w: truncated SimpleBlock header", ErrInvalidSeekableWebM)
		}
		// Track number is a 1-byte VINT (0x80 | trackNum) for track 1..126.
		if (sbHdr[0]&0x80) == 0 || (sbHdr[0]&0x7F) != expectedTrack {
			return fmt.Errorf("%w: SimpleBlock track mismatch", ErrInvalidSeekableWebM)
		}
		relTS := int16(binary.BigEndian.Uint16(sbHdr[1:3]))
		flags := sbHdr[3]
		if (flags & 0x06) != 0 {
			return fmt.Errorf("%w: unexpected lacing flags in VP8 SimpleBlock", ErrInvalidSeekableWebM)
		}
		payloadLen := int64(sbSize) - 4
		if blockIdx == 0 {
			if relTS != 0 {
				return fmt.Errorf("%w: Cue Cluster leading SimpleBlock has non-zero relative timestamp %d", ErrInvalidSeekableWebM, relTS)
			}
			if (flags & 0x80) == 0 {
				return fmt.Errorf("%w: Cluster first SimpleBlock is not flagged as keyframe", ErrInvalidSeekableWebM)
			}
			if payloadLen < 10 {
				return fmt.Errorf("%w: leading VP8 keyframe truncated", ErrInvalidSeekableWebM)
			}
			var kfHdr [10]byte
			if _, err := io.ReadFull(lr, kfHdr[:]); err != nil {
				return fmt.Errorf("%w: truncated VP8 keyframe header", ErrInvalidSeekableWebM)
			}
			kw, kh, ok := parseVP8KeyframeDimensions(kfHdr[:])
			if !ok {
				if requireFirstKeyframe {
					return fmt.Errorf("%w: first frame is not a decodable RFC 6386 VP8 keyframe", ErrInvalidSeekableWebM)
				}
				return fmt.Errorf("%w: cue target frame is not a decodable RFC 6386 VP8 keyframe", ErrInvalidSeekableWebM)
			}
			if kw != expectedW || kh != expectedH {
				return fmt.Errorf("%w: VP8 keyframe dimensions %dx%d mismatch Tracks %dx%d", ErrInvalidSeekableWebM, kw, kh, expectedW, expectedH)
			}
			// Check first-partition length fits inside payload (RFC 6386 §9.1 bits 5..23).
			firstPartLen := int64((uint32(kfHdr[0]) | (uint32(kfHdr[1]) << 8) | (uint32(kfHdr[2]) << 16)) >> 5)
			if 10+firstPartLen > payloadLen {
				return fmt.Errorf("%w: VP8 keyframe first partition exceeds frame payload", ErrInvalidSeekableWebM)
			}
			if payloadLen > 10 {
				if _, err := io.CopyN(io.Discard, lr, payloadLen-10); err != nil {
					return fmt.Errorf("%w: truncated VP8 keyframe payload", ErrInvalidSeekableWebM)
				}
			}
		} else {
			if relTS < 0 || tsVal+uint64(relTS) > durationMS {
				return fmt.Errorf("%w: SimpleBlock timestamp %d+%d exceeds Info.Duration %d", ErrInvalidSeekableWebM, tsVal, relTS, durationMS)
			}
			if _, err := io.CopyN(io.Discard, lr, payloadLen); err != nil {
				return fmt.Errorf("%w: truncated SimpleBlock payload", ErrInvalidSeekableWebM)
			}
		}
		blockIdx++
	}
	if blockIdx == 0 {
		return fmt.Errorf("%w: Cue Cluster contains no SimpleBlocks", ErrInvalidSeekableWebM)
	}
	return nil
}

func verifyEBMLDocTypeWebM(buf []byte) bool {
	br := bytes.NewReader(buf)
	for br.Len() > 0 {
		id, sz, unk, err := readElementHeader(br)
		if err != nil || unk || sz > uint64(br.Len()) {
			return false
		}
		data := make([]byte, sz)
		if _, err := io.ReadFull(br, data); err != nil {
			return false
		}
		if id == ebmlIDDocType && string(data) == "webm" {
			return true
		}
	}
	return false
}

func parseSeekHead(buf []byte) (map[uint32]uint64, error) {
	targets := make(map[uint32]uint64, 4)
	br := bytes.NewReader(buf)
	for br.Len() > 0 {
		id, sz, unk, err := readElementHeader(br)
		if err != nil || unk || sz > uint64(br.Len()) {
			return nil, fmt.Errorf("%w: malformed SeekHead", ErrInvalidSeekableWebM)
		}
		body := make([]byte, sz)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, fmt.Errorf("%w: truncated Seek entry", ErrInvalidSeekableWebM)
		}
		if id != ebmlIDSeek {
			continue
		}
		var targetID uint32
		var targetPos uint64
		var hasID, hasPos bool
		sbr := bytes.NewReader(body)
		for sbr.Len() > 0 {
			cid, csz, cunk, cerr := readElementHeader(sbr)
			if cerr != nil || cunk || csz > uint64(sbr.Len()) {
				return nil, fmt.Errorf("%w: malformed Seek child", ErrInvalidSeekableWebM)
			}
			val := make([]byte, csz)
			if _, cerr := io.ReadFull(sbr, val); cerr != nil {
				return nil, fmt.Errorf("%w: truncated Seek child", ErrInvalidSeekableWebM)
			}
			switch cid {
			case ebmlIDSeekID:
				if len(val) == 0 || len(val) > 4 {
					return nil, fmt.Errorf("%w: invalid SeekID length", ErrInvalidSeekableWebM)
				}
				var v uint32
				for _, b := range val {
					v = (v << 8) | uint32(b)
				}
				targetID = v
				hasID = true
			case ebmlIDSeekPosition:
				if len(val) == 0 || len(val) > 8 {
					return nil, fmt.Errorf("%w: invalid SeekPosition length", ErrInvalidSeekableWebM)
				}
				var v uint64
				for _, b := range val {
					v = (v << 8) | uint64(b)
				}
				targetPos = v
				hasPos = true
			}
		}
		if hasID && hasPos {
			targets[targetID] = targetPos
		}
	}
	return targets, nil
}

func parseInfo(buf []byte) (uint64, uint64, error) {
	br := bytes.NewReader(buf)
	var timeScale uint64 = 1000000
	var durationFloat float64
	hasDuration := false
	for br.Len() > 0 {
		id, sz, unk, err := readElementHeader(br)
		if err != nil || unk || sz > uint64(br.Len()) {
			return 0, 0, fmt.Errorf("%w: malformed Info", ErrInvalidSeekableWebM)
		}
		data := make([]byte, sz)
		if _, err := io.ReadFull(br, data); err != nil {
			return 0, 0, fmt.Errorf("%w: truncated Info", ErrInvalidSeekableWebM)
		}
		switch id {
		case ebmlIDTimeScale:
			if len(data) == 0 || len(data) > 8 {
				return 0, 0, fmt.Errorf("%w: invalid TimestampScale", ErrInvalidSeekableWebM)
			}
			var v uint64
			for _, b := range data {
				v = (v << 8) | uint64(b)
			}
			timeScale = v
		case ebmlIDDuration:
			switch len(data) {
			case 4:
				durationFloat = float64(math.Float32frombits(binary.BigEndian.Uint32(data)))
				hasDuration = true
			case 8:
				durationFloat = math.Float64frombits(binary.BigEndian.Uint64(data))
				hasDuration = true
			default:
				return 0, 0, fmt.Errorf("%w: invalid Duration float width", ErrInvalidSeekableWebM)
			}
		}
	}
	if !hasDuration || math.IsNaN(durationFloat) || math.IsInf(durationFloat, 0) || durationFloat <= 0 {
		return 0, 0, fmt.Errorf("%w: missing or non-positive Info.Duration", ErrInvalidSeekableWebM)
	}
	durMS := uint64(math.Round(durationFloat * float64(timeScale) / 1e6))
	return timeScale, durMS, nil
}

func parseVP8Tracks(buf []byte) (uint64, int, int, error) {
	br := bytes.NewReader(buf)
	for br.Len() > 0 {
		id, sz, unk, err := readElementHeader(br)
		if err != nil || unk || sz > uint64(br.Len()) {
			return 0, 0, 0, fmt.Errorf("%w: malformed Tracks", ErrInvalidSeekableWebM)
		}
		body := make([]byte, sz)
		if _, err := io.ReadFull(br, body); err != nil {
			return 0, 0, 0, fmt.Errorf("%w: truncated TrackEntry", ErrInvalidSeekableWebM)
		}
		if id != ebmlIDTrackEntry {
			continue
		}
		var codecID string
		var trackNum uint64
		var trackType uint64
		var width, height int
		tbr := bytes.NewReader(body)
		for tbr.Len() > 0 {
			cid, csz, cunk, cerr := readElementHeader(tbr)
			if cerr != nil || cunk || csz > uint64(tbr.Len()) {
				return 0, 0, 0, fmt.Errorf("%w: malformed TrackEntry child", ErrInvalidSeekableWebM)
			}
			val := make([]byte, csz)
			if _, cerr := io.ReadFull(tbr, val); cerr != nil {
				return 0, 0, 0, fmt.Errorf("%w: truncated TrackEntry child", ErrInvalidSeekableWebM)
			}
			switch cid {
			case ebmlIDTrackNumber:
				for _, b := range val {
					trackNum = (trackNum << 8) | uint64(b)
				}
			case ebmlIDCodecID:
				codecID = string(val)
			case ebmlIDTrackType:
				for _, b := range val {
					trackType = (trackType << 8) | uint64(b)
				}
			case ebmlIDVideo:
				vbr := bytes.NewReader(val)
				for vbr.Len() > 0 {
					vid, vsz, vunk, verr := readElementHeader(vbr)
					if verr != nil || vunk || vsz > uint64(vbr.Len()) {
						return 0, 0, 0, fmt.Errorf("%w: malformed Video element", ErrInvalidSeekableWebM)
					}
					vdata := make([]byte, vsz)
					if _, verr := io.ReadFull(vbr, vdata); verr != nil {
						return 0, 0, 0, fmt.Errorf("%w: truncated Video element", ErrInvalidSeekableWebM)
					}
					var dim uint64
					for _, b := range vdata {
						dim = (dim << 8) | uint64(b)
					}
					if vid == ebmlIDPixelWidth {
						width = int(dim)
					} else if vid == ebmlIDPixelHeight {
						height = int(dim)
					}
				}
			}
		}
		if trackType == 1 && trackNum > 0 && codecID == "V_VP8" && width > 0 && height > 0 {
			return trackNum, width, height, nil
		}
	}
	return 0, 0, 0, fmt.Errorf("%w: no V_VP8 video track found", ErrInvalidSeekableWebM)
}

func parseCues(buf []byte, expectedTrack uint64) ([]cuePoint, error) {
	br := bytes.NewReader(buf)
	var out []cuePoint
	for br.Len() > 0 {
		if len(out) >= maxVerifyCues {
			return nil, fmt.Errorf("%w: too many CuePoints", ErrInvalidSeekableWebM)
		}
		id, sz, unk, err := readElementHeader(br)
		if err != nil || unk || sz > uint64(br.Len()) {
			return nil, fmt.Errorf("%w: malformed Cues", ErrInvalidSeekableWebM)
		}
		body := make([]byte, sz)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, fmt.Errorf("%w: truncated CuePoint", ErrInvalidSeekableWebM)
		}
		if id != ebmlIDCuePoint {
			continue
		}
		var cp cuePoint
		var hasTime, hasPos, hasTrack bool
		var cueTrack uint64
		pbr := bytes.NewReader(body)
		for pbr.Len() > 0 {
			cid, csz, cunk, cerr := readElementHeader(pbr)
			if cerr != nil || cunk || csz > uint64(pbr.Len()) {
				return nil, fmt.Errorf("%w: malformed CuePoint child", ErrInvalidSeekableWebM)
			}
			val := make([]byte, csz)
			if _, cerr := io.ReadFull(pbr, val); cerr != nil {
				return nil, fmt.Errorf("%w: truncated CuePoint child", ErrInvalidSeekableWebM)
			}
			switch cid {
			case ebmlIDCueTime:
				var v uint64
				for _, b := range val {
					v = (v << 8) | uint64(b)
				}
				cp.timeMS = v
				hasTime = true
			case ebmlIDCueTrackPos:
				tbr := bytes.NewReader(val)
				for tbr.Len() > 0 {
					tid, tsz, tunk, terr := readElementHeader(tbr)
					if terr != nil || tunk || tsz > uint64(tbr.Len()) {
						return nil, fmt.Errorf("%w: malformed CueTrackPositions", ErrInvalidSeekableWebM)
					}
					tdata := make([]byte, tsz)
					if _, terr := io.ReadFull(tbr, tdata); terr != nil {
						return nil, fmt.Errorf("%w: truncated CueTrackPositions", ErrInvalidSeekableWebM)
					}
					switch tid {
					case ebmlIDCueTrack:
						var v uint64
						for _, b := range tdata {
							v = (v << 8) | uint64(b)
						}
						cueTrack = v
						hasTrack = true
					case ebmlIDCueClusterP:
						var v uint64
						for _, b := range tdata {
							v = (v << 8) | uint64(b)
						}
						cp.clusterPos = v
						hasPos = true
					}
				}
			}
		}
		if !hasTime || !hasPos || !hasTrack || cueTrack != expectedTrack {
			return nil, fmt.Errorf("%w: incomplete or mismatched CuePoint", ErrInvalidSeekableWebM)
		}
		out = append(out, cp)
	}
	return out, nil
}

func readElementHeader(r io.Reader) (id uint32, size uint64, unknown bool, err error) {
	var first [1]byte
	if _, err = io.ReadFull(r, first[:]); err != nil {
		return 0, 0, false, err
	}
	idLen := vintWidth(first[0])
	if idLen < 1 || idLen > 4 {
		return 0, 0, false, fmt.Errorf("%w: invalid EBML element ID", ErrInvalidSeekableWebM)
	}
	id = uint32(first[0])
	if idLen > 1 {
		var rest [3]byte
		if _, err = io.ReadFull(r, rest[:idLen-1]); err != nil {
			return 0, 0, false, err
		}
		for i := 0; i < idLen-1; i++ {
			id = (id << 8) | uint32(rest[i])
		}
	}

	if _, err = io.ReadFull(r, first[:]); err != nil {
		return 0, 0, false, err
	}
	szLen := vintWidth(first[0])
	if szLen < 1 || szLen > 8 {
		return 0, 0, false, fmt.Errorf("%w: invalid EBML VINT size", ErrInvalidSeekableWebM)
	}
	mask := byte(0xFF >> szLen)
	size = uint64(first[0] & mask)
	allOnes := size == uint64(mask)
	if szLen > 1 {
		var rest [7]byte
		if _, err = io.ReadFull(r, rest[:szLen-1]); err != nil {
			return 0, 0, false, err
		}
		for i := 0; i < szLen-1; i++ {
			if rest[i] != 0xFF {
				allOnes = false
			}
			size = (size << 8) | uint64(rest[i])
		}
	}
	return id, size, allOnes, nil
}

func vintWidth(b byte) int {
	for i := 0; i < 8; i++ {
		if (b & (0x80 >> i)) != 0 {
			return i + 1
		}
	}
	return 0
}

func readUintBE(r io.Reader, n int) (uint64, error) {
	if n <= 0 || n > 8 {
		return 0, fmt.Errorf("%w: invalid uint length %d", ErrInvalidSeekableWebM, n)
	}
	var buf [8]byte
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return 0, err
	}
	var v uint64
	for i := 0; i < n; i++ {
		v = (v << 8) | uint64(buf[i])
	}
	return v, nil
}
