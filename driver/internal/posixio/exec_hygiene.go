// Package posixio provides shared, security-hardened container-side POSIX file
// transfer, archive extraction/packing, and process-hygiene helpers used across
// runtime drivers (such as Docker and Apple Container) without depending on any
// specific container engine SDK.
package posixio

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// SandboxExecTagEnvKey is the environment variable key injected into container
// exec invocations so process trees can be reliably swept on cancellation.
const SandboxExecTagEnvKey = "SANDBOX_EXEC_TAG"

// ExecOOMAdjustWrapperScript raises oom_score_adj best-effort so OOM kills
// prioritize user commands over supervisory daemons (guestagent, Xvnc, code
// interpreter kernels), then exec-replaces the wrapper with /bin/sh -c "$1"
// so no extra shell lingers and exit codes (including 128+signal) pass through.
const ExecOOMAdjustWrapperScript = `printf 100 > /proc/self/oom_score_adj 2>/dev/null || true
exec /bin/sh -c "$1"`

// ExecForceKillScript sweeps any processes (including forked grandchildren)
// inside the target container carrying this exec's unique SANDBOX_EXEC_TAG,
// sending SIGTERM followed by a short grace period and SIGKILL.
const ExecForceKillScript = `tag="SANDBOX_EXEC_TAG=$1"
self="$$"
pids=""
for f in /proc/[0-9]*/environ; do
  p="${f#/proc/}"
  p="${p%/environ}"
  [ "$p" = "$self" ] && continue
  if tr '\0' '\n' < "$f" 2>/dev/null | grep -Fxq "$tag"; then
    pids="$pids $p"
  fi
done
[ -z "$pids" ] && exit 0
kill -TERM $pids 2>/dev/null || true
sleep 0.15 2>/dev/null || sleep 1
kill -KILL $pids 2>/dev/null || true`

// BinaryExecWatchdogScript runs a fixed argv command (passed strictly as
// positional parameters after "--", never interpolated) with two automatic
// termination guards:
//  1. Instant SIGTERM (and SIGKILL fallback) when stdin hits EOF via CloseWrite(),
//     so host-side context cancellation or frame-size limits terminate the
//     container helper immediately even if it is blocked before writing stdout.
//  2. Bounded timeout ($1 seconds) so the helper cannot outlive a crashed host.
//
// Watchdog subshells close stdout/stderr immediately so output demuxers observe
// only the wrapped binary's clean output stream, and traps reap child sleep/cat
// processes so zero orphan processes remain on exit.
const BinaryExecWatchdogScript = `sec=$1; shift
exec 3<&0
"$@" </dev/null 3<&- &
pid=$!
(
  trap 'kill "$c" 2>/dev/null; exit 0' TERM INT
  cat <&3 >/dev/null 2>&1 & c=$!
  wait "$c" 2>/dev/null
  kill -TERM "$pid" 2>/dev/null
  sleep 1 & s2=$!
  wait "$s2" 2>/dev/null
  kill -KILL "$pid" 2>/dev/null
) >/dev/null 2>&1 &
eof_wd=$!
(
  trap 'kill "$s" 2>/dev/null; exit 0' TERM INT
  sleep "$sec" & s=$!
  wait "$s" 2>/dev/null
  kill -TERM "$pid" 2>/dev/null
  sleep 1 & s2=$!
  wait "$s2" 2>/dev/null
  kill -KILL "$pid" 2>/dev/null
) </dev/null >/dev/null 2>&1 3<&- &
tm_wd=$!
exec 3<&-
wait "$pid"
rc=$?
kill -TERM "$eof_wd" "$tm_wd" 2>/dev/null || true
wait "$eof_wd" "$tm_wd" 2>/dev/null || true
exit "$rc"`

// RandomExecTag returns a cryptographically random 128-bit hex exec tag.
func RandomExecTag() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("exec-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}

// AppendExecTagEnv returns a copy of base with any prior SANDBOX_EXEC_TAG entry
// stripped and SANDBOX_EXEC_TAG=<tag> appended.
func AppendExecTagEnv(base []string, tag string) []string {
	prefix := SandboxExecTagEnvKey + "="
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, prefix+tag)
}

// BoundedBuffer is an io.Writer that retains up to Max bytes while cleanly
// draining excess input so container stdout/stderr pipes never block.
type BoundedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

// NewBoundedBuffer creates a BoundedBuffer retaining at most maxBytes.
func NewBoundedBuffer(maxBytes int) *BoundedBuffer {
	if maxBytes < 0 {
		maxBytes = 0
	}
	return &BoundedBuffer{max: maxBytes}
}

// Write retains up to the remaining capacity and discards any excess bytes
// cleanly without returning an error.
func (b *BoundedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = b.buf.Write(p[:remaining])
			b.truncated = true
		} else {
			_, _ = b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	// Drain excess bytes cleanly so the container process never blocks on pipe writes.
	return len(p), nil
}

// String returns the retained bytes as a string.
func (b *BoundedBuffer) String() string {
	return b.buf.String()
}

// Bytes returns the retained byte slice.
func (b *BoundedBuffer) Bytes() []byte {
	return b.buf.Bytes()
}

// Len returns the number of retained bytes.
func (b *BoundedBuffer) Len() int {
	return b.buf.Len()
}

// Truncated reports whether any written bytes were discarded due to capacity.
func (b *BoundedBuffer) Truncated() bool {
	return b.truncated
}
