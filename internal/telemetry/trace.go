package telemetry

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

var (
	ErrInvalidTraceParent = errors.New("invalid W3C traceparent header")
	traceparentPattern    = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)
)

const (
	allZeroTraceID = "00000000000000000000000000000000"
	allZeroSpanID  = "0000000000000000"
)

// TraceContext carries a validated W3C Trace Context across Product, Gateway,
// Provider, and Guest boundaries without exposing secrets or high-cardinality tags.
type TraceContext struct {
	TraceID string
	SpanID  string
	Flags   string
}

// ParseTraceParent strictly validates a W3C traceparent header value, rejecting
// malformed, oversized, all-zero, or control-character-bearing inputs.
func ParseTraceParent(header string) (TraceContext, error) {
	if len(header) != 55 || strings.ContainsAny(header, "\r\n\x00 ") {
		return TraceContext{}, ErrInvalidTraceParent
	}
	matches := traceparentPattern.FindStringSubmatch(header)
	if len(matches) != 4 || matches[1] == allZeroTraceID || matches[2] == allZeroSpanID {
		return TraceContext{}, ErrInvalidTraceParent
	}
	return TraceContext{TraceID: matches[1], SpanID: matches[2], Flags: matches[3]}, nil
}

// String formats the TraceContext as a canonical W3C traceparent header.
func (t TraceContext) String() string {
	return "00-" + t.TraceID + "-" + t.SpanID + "-" + t.Flags
}

// NewChildSpan preserves TraceID and Flags while generating a fresh 64-bit
// non-zero SpanID for downstream hop propagation.
func (t TraceContext) NewChildSpan() (TraceContext, error) {
	if _, err := ParseTraceParent(t.String()); err != nil {
		return TraceContext{}, ErrInvalidTraceParent
	}
	var buf [8]byte
	for range 4 {
		if _, err := rand.Read(buf[:]); err != nil {
			return TraceContext{}, ErrInvalidTraceParent
		}
		spanID := hex.EncodeToString(buf[:])
		if spanID != allZeroSpanID && spanID != t.SpanID {
			return TraceContext{TraceID: t.TraceID, SpanID: spanID, Flags: t.Flags}, nil
		}
	}
	return TraceContext{}, ErrInvalidTraceParent
}
