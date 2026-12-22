package recording

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	ivfFileHeaderSize  = 32
	ivfFrameHeaderSize = 12
)

type rawIVFHeader struct {
	FourCC      string
	Width       uint16
	Height      uint16
	TimebaseDen uint32 // ticks per second (e.g. 15)
	TimebaseNum uint32 // seconds per tick numerator (e.g. 1)
}

type rawIVFReader struct {
	br            *bufio.Reader
	maxFrameBytes int
	hdrBuf        [ivfFrameHeaderSize]byte
}

func newRawIVFReader(r io.Reader, maxFrameBytes int) (*rawIVFReader, rawIVFHeader, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var buf [ivfFileHeaderSize]byte
	if _, err := io.ReadFull(br, buf[:]); err != nil {
		return nil, rawIVFHeader{}, err
	}
	if string(buf[0:4]) != "DKIF" {
		return nil, rawIVFHeader{}, errors.New("invalid IVF signature")
	}
	headerSize := int(binary.LittleEndian.Uint16(buf[6:8]))
	if headerSize < ivfFileHeaderSize || headerSize > 1024 {
		return nil, rawIVFHeader{}, fmt.Errorf("invalid IVF header size %d", headerSize)
	}
	if headerSize > ivfFileHeaderSize {
		if _, err := io.CopyN(io.Discard, br, int64(headerSize-ivfFileHeaderSize)); err != nil {
			return nil, rawIVFHeader{}, err
		}
	}
	hdr := rawIVFHeader{
		FourCC:      string(buf[8:12]),
		Width:       binary.LittleEndian.Uint16(buf[12:14]),
		Height:      binary.LittleEndian.Uint16(buf[14:16]),
		TimebaseDen: binary.LittleEndian.Uint32(buf[16:20]),
		TimebaseNum: binary.LittleEndian.Uint32(buf[20:24]),
	}
	if hdr.FourCC != "VP80" {
		return nil, rawIVFHeader{}, fmt.Errorf("unsupported IVF codec %q (want VP80)", hdr.FourCC)
	}
	return &rawIVFReader{br: br, maxFrameBytes: maxFrameBytes}, hdr, nil
}

// nextFrame reads the next IVF frame header and payload, returning raw PTS in
// header timebase units (never rescaled). Oversized frames are skipped safely
// without unbounded RAM allocation.
func (r *rawIVFReader) nextFrame() (payload []byte, rawPTS uint64, skipped bool, err error) {
	if _, err = io.ReadFull(r.br, r.hdrBuf[:]); err != nil {
		return nil, 0, false, err
	}
	frameSize := int64(binary.LittleEndian.Uint32(r.hdrBuf[0:4]))
	rawPTS = binary.LittleEndian.Uint64(r.hdrBuf[4:12])
	if frameSize <= 0 {
		return nil, rawPTS, true, nil
	}
	if frameSize > int64(r.maxFrameBytes) {
		if _, err = io.CopyN(io.Discard, r.br, frameSize); err != nil {
			return nil, 0, false, err
		}
		return nil, rawPTS, true, nil
	}
	payload = make([]byte, frameSize)
	if _, err = io.ReadFull(r.br, payload); err != nil {
		return nil, 0, false, err
	}
	return payload, rawPTS, false, nil
}
