package instance

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	MaxCodeBytes               = 256 << 10
	MaxCodeOutputBytes         = 256 << 10
	MaxCodeDisplayBytes        = 512 << 10
	MaxCodeTotalDisplayBytes   = 2 << 20
	MaxCodeDisplays            = 8
	maxKernelFrameBytes        = 8 << 20
	maxCodeContextsPerInstance = 8
	maxCodeContextsGlobal      = 64
	defaultCodeContextIdleTTL  = 15 * time.Minute
	kernelStartupTimeout       = 10 * time.Second
	kernelHardTimeoutGrace     = 2 * time.Second
)

// ErrCodeInterpreterUnsupported is returned when the configured runtime driver
// does not implement interactive process execution required by stateful code
// interpreter contexts.
var ErrCodeInterpreterUnsupported = errors.New("stateful code interpreter is not supported by the active driver")

// InteractiveExecProcess represents one live bidirectional command execution
// attached to a running instance (stdin + demultiplexed stdout/stderr).
type InteractiveExecProcess interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	Stderr() io.Reader
	Close() error
}

// InteractiveExecDriver is a focused optional capability interface implemented
// by drivers that support attaching to a persistent interactive command inside
// a running instance.
type InteractiveExecDriver interface {
	StartInteractiveExec(ctx context.Context, id string, req ExecRequest) (InteractiveExecProcess, error)
}

// CodeContextSpec configures a new stateful code interpreter context.
type CodeContextSpec struct {
	Language string            `json:"language,omitempty"`
	Cwd      string            `json:"cwd,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
}

// Validate normalizes and validates a CodeContextSpec.
func (s *CodeContextSpec) Validate() error {
	lang := strings.ToLower(strings.TrimSpace(s.Language))
	if lang == "" {
		lang = "python"
	}
	if lang != "python" {
		return fmt.Errorf("%w: unsupported code interpreter language %q (supported: python)", ErrInvalidSpec, s.Language)
	}
	s.Language = lang
	probe := ExecRequest{
		Command: "true",
		Cwd:     s.Cwd,
		Env:     s.Env,
	}
	return probe.Validate()
}

// CodeContextInfo is the public metadata view of a stateful code context.
type CodeContextInfo struct {
	ContextID      string    `json:"context_id"`
	InstanceID     string    `json:"instance_id"`
	Language       string    `json:"language"`
	RuntimeVersion string    `json:"runtime_version,omitempty"`
	Cwd            string    `json:"cwd,omitempty"`
	ExecutionCount int       `json:"execution_count"`
	CreatedAt      time.Time `json:"created_at"`
	LastUsedAt     time.Time `json:"last_used_at"`
}

// CodeExecuteRequest specifies one code cell to execute in a stateful context.
type CodeExecuteRequest struct {
	Code           string `json:"code"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// Validate enforces bounded code payload size and timeout bounds.
func (r CodeExecuteRequest) Validate() error {
	if strings.TrimSpace(r.Code) == "" {
		return fmt.Errorf("%w: code is required", ErrInvalidSpec)
	}
	if len(r.Code) > MaxCodeBytes {
		return fmt.Errorf("%w: code exceeds %d bytes", ErrInvalidSpec, MaxCodeBytes)
	}
	if strings.ContainsRune(r.Code, 0) {
		return fmt.Errorf("%w: code contains NUL byte", ErrInvalidSpec)
	}
	maxSecs := int(MaxExecTimeout / time.Second)
	if r.TimeoutSeconds < 0 || r.TimeoutSeconds > maxSecs {
		return fmt.Errorf("%w: timeout_seconds must be between 0 and %d", ErrInvalidSpec, maxSecs)
	}
	return nil
}

// Timeout returns the effective per-execution timeout.
func (r CodeExecuteRequest) Timeout() time.Duration {
	if r.TimeoutSeconds <= 0 {
		return DefaultExecTimeout
	}
	return time.Duration(r.TimeoutSeconds) * time.Second
}

// CodeDisplayItem is one rich MIME-typed output emitted by a code cell
// (e.g. HTML table, PNG/SVG plot, Markdown, or JSON).
type CodeDisplayItem struct {
	MimeType string `json:"mime_type"`
	Data     string `json:"data"`
	Encoding string `json:"encoding,omitempty"` // "base64" for binary types like image/png
}

// CodeExecutionError captures a structured Python exception raised by a cell.
type CodeExecutionError struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Traceback string `json:"traceback"`
}

// CodeExecutionResult is the structured output of one stateful code execution.
type CodeExecutionResult struct {
	ContextID       string              `json:"context_id"`
	InstanceID      string              `json:"instance_id"`
	ExecutionCount  int                 `json:"execution_count"`
	Result          string              `json:"result,omitempty"`
	Stdout          string              `json:"stdout"`
	Stderr          string              `json:"stderr"`
	Truncated       bool                `json:"truncated,omitempty"`
	TimedOut        bool                `json:"timed_out,omitempty"`
	KernelRestarted bool                `json:"kernel_restarted,omitempty"`
	DisplayData     []CodeDisplayItem   `json:"display_data,omitempty"`
	Error           *CodeExecutionError `json:"error,omitempty"`
	DurationMS      int64               `json:"duration_ms"`
}

// CodeInterpreterService is an optional capability interface exposed by Service
// for stateful in-instance code execution (persistent Python kernel).
type CodeInterpreterService interface {
	CreateCodeContext(ctx context.Context, id string, spec CodeContextSpec) (CodeContextInfo, error)
	ListCodeContexts(ctx context.Context, id string) ([]CodeContextInfo, error)
	ExecuteCode(ctx context.Context, id, contextID string, req CodeExecuteRequest) (CodeExecutionResult, error)
	ResetCodeContext(ctx context.Context, id, contextID string) (CodeContextInfo, error)
	DeleteCodeContext(ctx context.Context, id, contextID string) error
}

const pythonBootstrapCommand = `exec python3 -u -c 'import base64,sys; exec(compile(base64.b64decode(sys.stdin.readline().strip()), "<sandbox_kernel>", "exec"))'`

const pythonKernelScript = `
import ast
import base64
import json
import os
import platform
import signal
import sys
import tempfile
import traceback

def _main():
    cfg_line = sys.stdin.readline()
    if not cfg_line:
        return
    cfg = json.loads(cfg_line)
    prefix = str(cfg["prefix"])
    max_output = int(cfg.get("max_output_bytes", 262144))
    max_display = int(cfg.get("max_display_bytes", 524288))
    max_total_display = int(cfg.get("max_total_display_bytes", 2097152))
    max_displays = int(cfg.get("max_displays", 8))

    proto_in_fd = os.dup(0)
    proto_out_fd = os.dup(1)
    try:
        os.set_inheritable(proto_in_fd, False)
        os.set_inheritable(proto_out_fd, False)
    except Exception:
        pass
    devnull_fd = os.open(os.devnull, os.O_RDWR)
    try:
        os.dup2(devnull_fd, 0)
    finally:
        os.close(devnull_fd)

    # Close any unexpected inherited file descriptors >= 3 so parent/control FDs
    # can never leak into user Python code or bypass mount namespace isolation.
    _keep_fds = {0, 1, 2, proto_in_fd, proto_out_fd}
    _closed_via_proc = False
    for _fd_dir in ("/proc/self/fd", "/dev/fd"):
        if os.path.isdir(_fd_dir):
            try:
                _entries = os.listdir(_fd_dir)
                for _name in _entries:
                    try:
                        _fd = int(_name)
                    except ValueError:
                        continue
                    if _fd >= 3 and _fd not in _keep_fds:
                        try:
                            os.close(_fd)
                        except OSError:
                            pass
                _closed_via_proc = True
                break
            except OSError:
                pass
    if not _closed_via_proc:
        for _fd in range(3, 1024):
            if _fd not in _keep_fds:
                try:
                    os.close(_fd)
                except OSError:
                    pass

    proto_in = os.fdopen(proto_in_fd, "r", encoding="utf-8", errors="replace")
    proto_out = os.fdopen(proto_out_fd, "w", encoding="utf-8", buffering=1)

    def _send(payload):
        proto_out.write(prefix + json.dumps(payload, ensure_ascii=False) + "\n")
        proto_out.flush()

    displays_ref = []
    displays_bytes_ref = [0]

    def _append_display(item):
        if len(displays_ref) >= max_displays:
            return False
        item_bytes = len(str(item.get("data", "")).encode("utf-8"))
        if displays_bytes_ref[0] + item_bytes > max_total_display:
            return False
        displays_ref.append(item)
        displays_bytes_ref[0] += item_bytes
        return True

    def _extract_rich(obj):
        items = []
        checks = (
            ("_repr_png_", "image/png", True),
            ("_repr_jpeg_", "image/jpeg", True),
            ("_repr_svg_", "image/svg+xml", False),
            ("_repr_html_", "text/html", False),
            ("_repr_markdown_", "text/markdown", False),
            ("_repr_json_", "application/json", False),
        )
        for attr, mime, is_bin in checks:
            if len(displays_ref) + len(items) >= max_displays:
                break
            fn = getattr(obj, attr, None)
            if not callable(fn):
                continue
            try:
                val = fn()
            except Exception:
                continue
            if val is None:
                continue
            if isinstance(val, tuple) and len(val) > 0:
                val = val[0]
            if mime == "application/json" and not isinstance(val, str):
                try:
                    val = json.dumps(val, ensure_ascii=False)
                except Exception:
                    continue
            if is_bin:
                if isinstance(val, (bytes, bytearray)):
                    raw = bytes(val)
                    if len(raw) > max_display:
                        continue
                    data = base64.b64encode(raw).decode("ascii")
                    items.append({"mime_type": mime, "data": data, "encoding": "base64"})
                elif isinstance(val, str):
                    try:
                        decoded = base64.b64decode(val.encode("ascii"), validate=True)
                    except Exception:
                        continue
                    if len(decoded) > max_display:
                        continue
                    data = base64.b64encode(decoded).decode("ascii")
                    items.append({"mime_type": mime, "data": data, "encoding": "base64"})
            else:
                if isinstance(val, (bytes, bytearray)):
                    val = bytes(val).decode("utf-8", errors="replace")
                if isinstance(val, str) and len(val.encode("utf-8")) <= max_display:
                    items.append({"mime_type": mime, "data": val})
        return items

    def _display(*objs):
        for obj in objs:
            if len(displays_ref) >= max_displays:
                return
            rich = _extract_rich(obj)
            if rich:
                for item in rich:
                    _append_display(item)
            else:
                text = repr(obj)
                if len(text.encode("utf-8")) <= max_display:
                    _append_display({"mime_type": "text/plain", "data": text})

    namespace = {
        "__name__": "__main__",
        "__builtins__": __builtins__,
        "display": _display,
    }

    has_alarm = hasattr(signal, "SIGALRM") and hasattr(signal, "alarm")

    def _alarm_handler(_signum, _frame):
        raise TimeoutError("execution timed out")

    _send({"event": "ready", "python": platform.python_version()})

    while True:
        line = proto_in.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        req_id = str(req.get("id", ""))
        code = str(req.get("code", ""))
        timeout_s = int(req.get("timeout_seconds", 0))

        displays_ref.clear()
        displays_bytes_ref[0] = 0
        result_text = ""
        err_obj = None
        timed_out = False
        truncated = False
        stdout_text = ""
        stderr_text = ""

        tmp_out = tempfile.TemporaryFile(mode="w+b")
        tmp_err = tempfile.TemporaryFile(mode="w+b")
        saved_stdout = sys.stdout
        saved_stderr = sys.stderr
        saved_fd1 = os.dup(1)
        saved_fd2 = os.dup(2)
        prev_alarm = None

        try:
            sys.stdout.flush()
            sys.stderr.flush()
            os.dup2(tmp_out.fileno(), 1)
            os.dup2(tmp_err.fileno(), 2)
            if has_alarm and timeout_s > 0:
                prev_alarm = signal.signal(signal.SIGALRM, _alarm_handler)
                signal.alarm(timeout_s)

            tree = ast.parse(code, "<cell>", "exec")
            last_expr = None
            if tree.body and isinstance(tree.body[-1], ast.Expr):
                last_expr = tree.body.pop()
            if tree.body:
                exec(compile(tree, "<cell>", "exec"), namespace, namespace)
            if last_expr is not None:
                expr_mod = ast.Expression(last_expr.value)
                ast.fix_missing_locations(expr_mod)
                val = eval(compile(expr_mod, "<cell>", "eval"), namespace, namespace)
                if val is not None:
                    namespace["_"] = val
                    raw_repr = repr(val)
                    if len(raw_repr.encode("utf-8")) > max_output:
                        raw_repr = raw_repr[:max_output]
                        truncated = True
                    result_text = raw_repr
                    for item in _extract_rich(val):
                        _append_display(item)
        except TimeoutError as exc:
            timed_out = True
            err_obj = {
                "name": type(exc).__name__,
                "value": str(exc),
                "traceback": traceback.format_exc(),
            }
        except BaseException as exc:
            if isinstance(exc, SystemExit):
                err_obj = {
                    "name": "SystemExit",
                    "value": str(exc.code),
                    "traceback": traceback.format_exc(),
                }
            else:
                err_obj = {
                    "name": type(exc).__name__,
                    "value": str(exc),
                    "traceback": traceback.format_exc(),
                }
        finally:
            if has_alarm and timeout_s > 0:
                signal.alarm(0)
                if prev_alarm is not None:
                    signal.signal(signal.SIGALRM, prev_alarm)
            try:
                sys.stdout.flush()
            except Exception:
                pass
            try:
                sys.stderr.flush()
            except Exception:
                pass
            sys.stdout = saved_stdout
            sys.stderr = saved_stderr
            os.dup2(saved_fd1, 1)
            os.dup2(saved_fd2, 2)
            os.close(saved_fd1)
            os.close(saved_fd2)

            tmp_out.seek(0)
            out_bytes = tmp_out.read(max_output + 1)
            if len(out_bytes) > max_output:
                out_bytes = out_bytes[:max_output]
                truncated = True
            stdout_text = out_bytes.decode("utf-8", errors="replace")
            tmp_out.close()

            tmp_err.seek(0)
            err_bytes = tmp_err.read(max_output + 1)
            if len(err_bytes) > max_output:
                err_bytes = err_bytes[:max_output]
                truncated = True
            stderr_text = err_bytes.decode("utf-8", errors="replace")
            tmp_err.close()

        resp = {
            "event": "result",
            "id": req_id,
            "result": result_text,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "truncated": truncated,
            "timed_out": timed_out,
        }
        if displays_ref:
            resp["display_data"] = list(displays_ref)
        if err_obj is not None:
            resp["error"] = err_obj
        _send(resp)

_main()
`

type kernelProcess struct {
	proc       InteractiveExecProcess
	cancel     context.CancelFunc
	prefix     string
	pythonVer  string
	reader     *bufio.Reader
	stderrBuf  *bytes.Buffer
	stderrMu   sync.Mutex
	stderrDone chan struct{}
	closeOnce  sync.Once
}

func (k *kernelProcess) close() {
	if k == nil {
		return
	}
	k.closeOnce.Do(func() {
		if k.cancel != nil {
			k.cancel()
		}
		if k.proc != nil {
			_ = k.proc.Close()
		}
	})
}

func (k *kernelProcess) stderrSnippet() string {
	k.stderrMu.Lock()
	defer k.stderrMu.Unlock()
	return strings.TrimSpace(k.stderrBuf.String())
}

type kernelFrame struct {
	Event       string              `json:"event"`
	ID          string              `json:"id,omitempty"`
	Python      string              `json:"python,omitempty"`
	Result      string              `json:"result,omitempty"`
	Stdout      string              `json:"stdout,omitempty"`
	Stderr      string              `json:"stderr,omitempty"`
	Truncated   bool                `json:"truncated,omitempty"`
	TimedOut    bool                `json:"timed_out,omitempty"`
	DisplayData []CodeDisplayItem   `json:"display_data,omitempty"`
	Error       *CodeExecutionError `json:"error,omitempty"`
}

func startPythonKernel(ctx context.Context, driver InteractiveExecDriver, instanceID string, spec CodeContextSpec) (*kernelProcess, error) {
	prefixBytes := make([]byte, 16)
	if _, err := rand.Read(prefixBytes); err != nil {
		return nil, fmt.Errorf("generate kernel frame prefix: %w", err)
	}
	prefix := "__SBX_KI_" + hex.EncodeToString(prefixBytes) + "__:"

	startCtx, startCancel := context.WithTimeout(ctx, kernelStartupTimeout)
	defer startCancel()

	procCtx, procCancel := context.WithCancel(context.Background())
	// Abort Docker setup & kernel handshake if caller ctx cancels or startup
	// times out, then disarm once the kernel is ready so procCtx tracks the
	// long-lived kernel lifecycle.
	stopStartupAbort := context.AfterFunc(startCtx, func() {
		procCancel()
	})
	req := ExecRequest{
		Command: pythonBootstrapCommand,
		Cwd:     spec.Cwd,
		Env:     maps.Clone(spec.Env),
	}
	proc, err := driver.StartInteractiveExec(procCtx, instanceID, req)
	if err != nil {
		stopStartupAbort()
		procCancel()
		if startCtx.Err() != nil {
			return nil, fmt.Errorf("python kernel startup timed out: %w", startCtx.Err())
		}
		return nil, err
	}

	kp := &kernelProcess{
		proc:       proc,
		cancel:     procCancel,
		prefix:     prefix,
		reader:     bufio.NewReaderSize(proc.Stdout(), 64<<10),
		stderrBuf:  &bytes.Buffer{},
		stderrDone: make(chan struct{}),
	}
	// Drain kernel bootstrap/fatal stderr continuously into a small bounded buffer
	// so the pipe never stalls.
	go func() {
		defer close(kp.stderrDone)
		buf := make([]byte, 1024)
		for {
			n, rErr := proc.Stderr().Read(buf)
			if n > 0 {
				kp.stderrMu.Lock()
				if kp.stderrBuf.Len() < 4096 {
					rem := 4096 - kp.stderrBuf.Len()
					if n > rem {
						kp.stderrBuf.Write(buf[:rem])
					} else {
						kp.stderrBuf.Write(buf[:n])
					}
				}
				kp.stderrMu.Unlock()
			}
			if rErr != nil {
				return
			}
		}
	}()

	// Send bootstrap script line 1 (base64) + config JSON line 2.
	cfgJSON, err := json.Marshal(map[string]any{
		"prefix":                  prefix,
		"max_output_bytes":        MaxCodeOutputBytes,
		"max_display_bytes":       MaxCodeDisplayBytes,
		"max_total_display_bytes": MaxCodeTotalDisplayBytes,
		"max_displays":            MaxCodeDisplays,
	})
	if err != nil {
		stopStartupAbort()
		kp.close()
		return nil, fmt.Errorf("marshal kernel config: %w", err)
	}
	bootstrapPayload := base64.StdEncoding.EncodeToString([]byte(pythonKernelScript)) + "\n" + string(cfgJSON) + "\n"

	type readyOutcome struct {
		frame kernelFrame
		err   error
	}
	readyCh := make(chan readyOutcome, 1)
	go func() {
		if _, wErr := io.WriteString(proc.Stdin(), bootstrapPayload); wErr != nil {
			readyCh <- readyOutcome{err: fmt.Errorf("write python kernel bootstrap: %w", wErr)}
			return
		}
		frame, rErr := readKernelFrame(kp.reader, prefix)
		readyCh <- readyOutcome{frame: frame, err: rErr}
	}()

	select {
	case <-startCtx.Done():
		stopStartupAbort()
		kp.close()
		<-readyCh
		return nil, fmt.Errorf("python kernel startup timed out: %w", startCtx.Err())
	case out := <-readyCh:
		stopStartupAbort()
		if out.err != nil {
			kp.close()
			select {
			case <-kp.stderrDone:
			case <-time.After(200 * time.Millisecond):
			}
			if diag := kp.stderrSnippet(); diag != "" {
				return nil, fmt.Errorf("start python kernel: %w (stderr: %s)", out.err, diag)
			}
			return nil, fmt.Errorf("start python kernel: %w", out.err)
		}
		if out.frame.Event != "ready" {
			kp.close()
			return nil, fmt.Errorf("unexpected python kernel handshake event %q", out.frame.Event)
		}
		kp.pythonVer = out.frame.Python
		return kp, nil
	}
}

func readKernelFrame(r *bufio.Reader, prefix string) (kernelFrame, error) {
	for {
		line, err := readBoundedLine(r, maxKernelFrameBytes)
		if err != nil {
			return kernelFrame{}, err
		}
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		payload := strings.TrimPrefix(line, prefix)
		var frame kernelFrame
		if err := json.Unmarshal([]byte(payload), &frame); err != nil {
			return kernelFrame{}, fmt.Errorf("decode kernel frame: %w", err)
		}
		return frame, nil
	}
}

func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf bytes.Buffer
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(frag) > 0 {
			if buf.Len()+len(frag) > maxBytes {
				return "", fmt.Errorf("kernel output frame exceeds %d bytes", maxBytes)
			}
			buf.Write(frag)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() > 0 {
				return buf.String(), nil
			}
			return "", err
		}
		if !isPrefix {
			return buf.String(), nil
		}
	}
}

type managedCodeContext struct {
	id         string
	instanceID string
	spec       CodeContextSpec
	createdAt  time.Time

	execGate chan struct{} // buffered(1), serializes RunCode/Reset/Close on this context

	mu             sync.Mutex
	closed         bool
	inUse          bool
	kernel         *kernelProcess
	runtimeVersion string
	executionCount int
	lastUsedAt     time.Time
}

func (c *managedCodeContext) acquire(ctx context.Context) error {
	select {
	case c.execGate <- struct{}{}:
		c.mu.Lock()
		c.inUse = true
		c.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *managedCodeContext) release() {
	c.mu.Lock()
	c.inUse = false
	c.mu.Unlock()
	<-c.execGate
}

func (c *managedCodeContext) info() CodeContextInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return CodeContextInfo{
		ContextID:      c.id,
		InstanceID:     c.instanceID,
		Language:       c.spec.Language,
		RuntimeVersion: c.runtimeVersion,
		Cwd:            c.spec.Cwd,
		ExecutionCount: c.executionCount,
		CreatedAt:      c.createdAt,
		LastUsedAt:     c.lastUsedAt,
	}
}

func (c *managedCodeContext) close() {
	c.mu.Lock()
	c.closed = true
	k := c.kernel
	c.kernel = nil
	c.mu.Unlock()
	k.close()
}

type codeContextManager struct {
	mu       sync.Mutex
	contexts map[string]*managedCodeContext // key: instanceID + "\x00" + contextID
	idleTTL  time.Duration
	onEvict  func(targetID, contextID string)
}

func newCodeContextManager() *codeContextManager {
	return &codeContextManager{
		contexts: make(map[string]*managedCodeContext),
		idleTTL:  defaultCodeContextIdleTTL,
	}
}

func (m *codeContextManager) closeEvicted(evicted []*managedCodeContext) {
	for _, e := range evicted {
		e.close()
		if m.onEvict != nil {
			m.onEvict(e.instanceID, e.id)
		}
	}
}

func codeContextKey(instanceID, contextID string) string {
	return instanceID + "\x00" + contextID
}

func (m *codeContextManager) pruneExpiredLocked(now time.Time) []*managedCodeContext {
	if m.idleTTL <= 0 {
		return nil
	}
	var evicted []*managedCodeContext
	for k, c := range m.contexts {
		c.mu.Lock()
		inUse := c.inUse
		idle := now.Sub(c.lastUsedAt)
		c.mu.Unlock()
		if !inUse && idle > m.idleTTL {
			delete(m.contexts, k)
			evicted = append(evicted, c)
		}
	}
	return evicted
}

func (m *codeContextManager) countForInstanceLocked(instanceID string) int {
	n := 0
	for _, c := range m.contexts {
		if c.instanceID == instanceID {
			n++
		}
	}
	return n
}

func (m *codeContextManager) closeInstance(instanceID string) {
	m.mu.Lock()
	var toClose []*managedCodeContext
	for k, c := range m.contexts {
		if c.instanceID == instanceID {
			delete(m.contexts, k)
			toClose = append(toClose, c)
		}
	}
	m.mu.Unlock()
	for _, c := range toClose {
		c.close()
	}
}

func (m *codeContextManager) get(instanceID, contextID string, now time.Time) (*managedCodeContext, bool) {
	m.mu.Lock()
	evicted := m.pruneExpiredLocked(now)
	c, ok := m.contexts[codeContextKey(instanceID, contextID)]
	m.mu.Unlock()
	m.closeEvicted(evicted)
	return c, ok
}

func (m *codeContextManager) list(instanceID string, now time.Time) []CodeContextInfo {
	m.mu.Lock()
	evicted := m.pruneExpiredLocked(now)
	out := make([]CodeContextInfo, 0)
	for _, c := range m.contexts {
		if c.instanceID == instanceID {
			out = append(out, c.info())
		}
	}
	m.mu.Unlock()
	m.closeEvicted(evicted)
	slices.SortFunc(out, func(a, b CodeContextInfo) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ContextID, b.ContextID)
	})
	return out
}

func (m *codeContextManager) remove(instanceID, contextID string) (*managedCodeContext, bool) {
	m.mu.Lock()
	key := codeContextKey(instanceID, contextID)
	c, ok := m.contexts[key]
	if ok {
		delete(m.contexts, key)
	}
	m.mu.Unlock()
	return c, ok
}

func newCodeContextID() (string, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate code context id: %w", err)
	}
	return "ctx_" + hex.EncodeToString(raw), nil
}

func validateCodeContextID(id string) error {
	if len(id) < 5 || len(id) > 64 || !strings.HasPrefix(id, "ctx_") {
		return fmt.Errorf("%w: invalid code context id", ErrInvalidSpec)
	}
	for i := 4; i < len(id); i++ {
		ch := id[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return fmt.Errorf("%w: invalid code context id", ErrInvalidSpec)
		}
	}
	return nil
}

// CreateCodeContext starts a persistent stateful Python interpreter kernel
// inside a running instance.
func (s *service) CreateCodeContext(ctx context.Context, id string, spec CodeContextSpec) (CodeContextInfo, error) {
	if err := ValidateID(id); err != nil {
		return CodeContextInfo{}, err
	}
	if err := spec.Validate(); err != nil {
		return CodeContextInfo{}, err
	}
	iDriver, ok := s.driver.(InteractiveExecDriver)
	if !ok {
		return CodeContextInfo{}, ErrCodeInterpreterUnsupported
	}
	inst, err := s.Inspect(ctx, id)
	if err != nil {
		return CodeContextInfo{}, err
	}
	if inst.State != StateRunning {
		return CodeContextInfo{}, fmt.Errorf("%w: instance %q must be running to create code context (current state %q)", ErrInvalidTransition, id, inst.State)
	}

	now := s.now().UTC()
	s.code.mu.Lock()
	evicted := s.code.pruneExpiredLocked(now)
	if len(s.code.contexts) >= maxCodeContextsGlobal {
		s.code.mu.Unlock()
		for _, e := range evicted {
			e.close()
		}
		return CodeContextInfo{}, fmt.Errorf("%w: global code interpreter context limit (%d) reached", ErrLimitExceeded, maxCodeContextsGlobal)
	}
	if s.code.countForInstanceLocked(id) >= maxCodeContextsPerInstance {
		s.code.mu.Unlock()
		for _, e := range evicted {
			e.close()
		}
		return CodeContextInfo{}, fmt.Errorf("%w: instance code interpreter context limit (%d) reached", ErrLimitExceeded, maxCodeContextsPerInstance)
	}
	s.code.mu.Unlock()
	for _, e := range evicted {
		e.close()
	}

	ctxID, err := newCodeContextID()
	if err != nil {
		return CodeContextInfo{}, err
	}
	kp, err := startPythonKernel(ctx, iDriver, id, spec)
	if err != nil {
		return CodeContextInfo{}, err
	}

	managed := &managedCodeContext{
		id:             ctxID,
		instanceID:     id,
		spec:           CodeContextSpec{Language: spec.Language, Cwd: spec.Cwd, Env: maps.Clone(spec.Env)},
		createdAt:      now,
		execGate:       make(chan struct{}, 1),
		kernel:         kp,
		runtimeVersion: kp.pythonVer,
		lastUsedAt:     now,
	}

	s.code.mu.Lock()
	if len(s.code.contexts) >= maxCodeContextsGlobal || s.code.countForInstanceLocked(id) >= maxCodeContextsPerInstance {
		s.code.mu.Unlock()
		managed.close()
		return CodeContextInfo{}, fmt.Errorf("%w: code interpreter context limit reached", ErrLimitExceeded)
	}
	s.code.contexts[codeContextKey(id, ctxID)] = managed
	s.code.mu.Unlock()

	return managed.info(), nil
}

// ListCodeContexts lists active stateful code interpreter contexts for an instance.
func (s *service) ListCodeContexts(ctx context.Context, id string) ([]CodeContextInfo, error) {
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	if _, ok := s.driver.(InteractiveExecDriver); !ok {
		return nil, ErrCodeInterpreterUnsupported
	}
	if _, err := s.Inspect(ctx, id); err != nil {
		return nil, err
	}
	return s.code.list(id, s.now().UTC()), nil
}

// ExecuteCode runs one code cell inside an existing stateful code context,
// preserving imported modules and in-memory variables across calls.
func (s *service) ExecuteCode(ctx context.Context, id, contextID string, req CodeExecuteRequest) (CodeExecutionResult, error) {
	if err := ValidateID(id); err != nil {
		return CodeExecutionResult{}, err
	}
	if err := validateCodeContextID(contextID); err != nil {
		return CodeExecutionResult{}, err
	}
	if err := req.Validate(); err != nil {
		return CodeExecutionResult{}, err
	}
	iDriver, ok := s.driver.(InteractiveExecDriver)
	if !ok {
		return CodeExecutionResult{}, ErrCodeInterpreterUnsupported
	}
	inst, err := s.Inspect(ctx, id)
	if err != nil {
		return CodeExecutionResult{}, err
	}
	if inst.State != StateRunning {
		return CodeExecutionResult{}, fmt.Errorf("%w: instance %q must be running to execute code (current state %q)", ErrInvalidTransition, id, inst.State)
	}
	managed, ok := s.code.get(id, contextID, s.now().UTC())
	if !ok {
		return CodeExecutionResult{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	if err := managed.acquire(ctx); err != nil {
		return CodeExecutionResult{}, err
	}
	defer managed.release()

	managed.mu.Lock()
	if managed.closed {
		managed.mu.Unlock()
		return CodeExecutionResult{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	kp := managed.kernel
	managed.mu.Unlock()

	restarted := false
	if kp == nil {
		newKP, err := startPythonKernel(ctx, iDriver, id, managed.spec)
		if err != nil {
			return CodeExecutionResult{}, err
		}
		managed.mu.Lock()
		if managed.closed {
			managed.mu.Unlock()
			newKP.close()
			return CodeExecutionResult{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
		}
		managed.kernel = newKP
		managed.runtimeVersion = newKP.pythonVer
		managed.mu.Unlock()
		kp = newKP
		restarted = true
	}

	reqIDBytes := make([]byte, 8)
	_, _ = rand.Read(reqIDBytes)
	reqID := hex.EncodeToString(reqIDBytes)

	timeout := req.Timeout()
	timeoutSec := max(int(timeout/time.Second), 1)
	wireReq, err := json.Marshal(map[string]any{
		"id":              reqID,
		"code":            req.Code,
		"timeout_seconds": timeoutSec,
	})
	if err != nil {
		return CodeExecutionResult{}, fmt.Errorf("marshal code request: %w", err)
	}
	wireReq = append(wireReq, '\n')

	started := s.now()
	hardCtx, hardCancel := context.WithTimeout(ctx, timeout+kernelHardTimeoutGrace)
	defer hardCancel()

	type execOutcome struct {
		frame kernelFrame
		err   error
	}
	doneCh := make(chan execOutcome, 1)
	go func() {
		if _, wErr := kp.proc.Stdin().Write(wireReq); wErr != nil {
			doneCh <- execOutcome{err: wErr}
			return
		}
		for {
			frame, rErr := readKernelFrame(kp.reader, kp.prefix)
			if rErr != nil {
				doneCh <- execOutcome{err: rErr}
				return
			}
			if frame.Event == "result" && frame.ID == reqID {
				doneCh <- execOutcome{frame: frame}
				return
			}
		}
	}()

	var outcome execOutcome
	select {
	case <-hardCtx.Done():
		// Hard timeout or caller cancellation: terminate the wedged kernel so the
		// context can recover cleanly on next execution or reset.
		managed.mu.Lock()
		if managed.kernel == kp {
			managed.kernel = nil
		}
		managed.executionCount++
		count := managed.executionCount
		managed.lastUsedAt = s.now().UTC()
		managed.mu.Unlock()
		kp.close()
		<-doneCh

		if ctx.Err() != nil {
			return CodeExecutionResult{}, ctx.Err()
		}
		return CodeExecutionResult{
			ContextID:       contextID,
			InstanceID:      id,
			ExecutionCount:  count,
			TimedOut:        true,
			KernelRestarted: true,
			Error: &CodeExecutionError{
				Name:      "TimeoutError",
				Value:     fmt.Sprintf("code execution exceeded %ds and kernel was terminated", timeoutSec),
				Traceback: "TimeoutError: execution timed out (kernel process terminated)",
			},
			DurationMS: s.now().Sub(started).Milliseconds(),
		}, nil
	case outcome = <-doneCh:
	}

	if outcome.err != nil {
		managed.mu.Lock()
		if managed.kernel == kp {
			managed.kernel = nil
		}
		managed.lastUsedAt = s.now().UTC()
		managed.mu.Unlock()
		kp.close()
		return CodeExecutionResult{}, fmt.Errorf("code interpreter kernel exited unexpectedly: %w", outcome.err)
	}

	managed.mu.Lock()
	managed.executionCount++
	count := managed.executionCount
	managed.lastUsedAt = s.now().UTC()
	managed.mu.Unlock()

	return CodeExecutionResult{
		ContextID:       contextID,
		InstanceID:      id,
		ExecutionCount:  count,
		Result:          outcome.frame.Result,
		Stdout:          outcome.frame.Stdout,
		Stderr:          outcome.frame.Stderr,
		Truncated:       outcome.frame.Truncated,
		TimedOut:        outcome.frame.TimedOut,
		KernelRestarted: restarted,
		DisplayData:     outcome.frame.DisplayData,
		Error:           outcome.frame.Error,
		DurationMS:      s.now().Sub(started).Milliseconds(),
	}, nil
}

// ResetCodeContext restarts the underlying Python kernel process, clearing all
// in-memory variables and imported state while keeping the same context ID.
func (s *service) ResetCodeContext(ctx context.Context, id, contextID string) (CodeContextInfo, error) {
	if err := ValidateID(id); err != nil {
		return CodeContextInfo{}, err
	}
	if err := validateCodeContextID(contextID); err != nil {
		return CodeContextInfo{}, err
	}
	iDriver, ok := s.driver.(InteractiveExecDriver)
	if !ok {
		return CodeContextInfo{}, ErrCodeInterpreterUnsupported
	}
	inst, err := s.Inspect(ctx, id)
	if err != nil {
		return CodeContextInfo{}, err
	}
	if inst.State != StateRunning {
		return CodeContextInfo{}, fmt.Errorf("%w: instance %q must be running to reset code context (current state %q)", ErrInvalidTransition, id, inst.State)
	}
	managed, ok := s.code.get(id, contextID, s.now().UTC())
	if !ok {
		return CodeContextInfo{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	if err := managed.acquire(ctx); err != nil {
		return CodeContextInfo{}, err
	}
	defer managed.release()

	managed.mu.Lock()
	if managed.closed {
		managed.mu.Unlock()
		return CodeContextInfo{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	oldKP := managed.kernel
	managed.kernel = nil
	managed.mu.Unlock()
	oldKP.close()

	newKP, err := startPythonKernel(ctx, iDriver, id, managed.spec)
	if err != nil {
		return CodeContextInfo{}, err
	}
	managed.mu.Lock()
	if managed.closed {
		managed.mu.Unlock()
		newKP.close()
		return CodeContextInfo{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	managed.kernel = newKP
	managed.runtimeVersion = newKP.pythonVer
	managed.executionCount = 0
	managed.lastUsedAt = s.now().UTC()
	managed.mu.Unlock()

	return managed.info(), nil
}

// DeleteCodeContext terminates the kernel process and removes the context.
func (s *service) DeleteCodeContext(ctx context.Context, id, contextID string) error {
	if err := ValidateID(id); err != nil {
		return err
	}
	if err := validateCodeContextID(contextID); err != nil {
		return err
	}
	if _, ok := s.driver.(InteractiveExecDriver); !ok {
		return ErrCodeInterpreterUnsupported
	}
	if _, err := s.Inspect(ctx, id); err != nil {
		return err
	}
	managed, ok := s.code.remove(id, contextID)
	if !ok {
		return fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	managed.close()
	return nil
}

// CodeKernelPool manages persistent stateful Python interpreter kernels keyed
// by an arbitrary target container/slot ID. It reuses the exact same fd-isolated
// Python kernel, quotas, SIGALRM soft timeouts, and hard-kill recovery as
// instance.Service so Composable Workspaces can host sub-5ms stateful Python
// contexts inside running capability slots without Jupyter overhead.
type CodeKernelPool struct {
	driver InteractiveExecDriver
	now    func() time.Time
	code   *codeContextManager
}

// NewCodeKernelPool constructs a CodeKernelPool backed by driver.
func NewCodeKernelPool(driver InteractiveExecDriver, clock func() time.Time) *CodeKernelPool {
	if clock == nil {
		clock = time.Now
	}
	return &CodeKernelPool{
		driver: driver,
		now:    clock,
		code:   newCodeContextManager(),
	}
}

// Create starts a new persistent Python kernel inside targetID.
func (p *CodeKernelPool) Create(ctx context.Context, targetID string, spec CodeContextSpec) (CodeContextInfo, error) {
	if p == nil || p.driver == nil {
		return CodeContextInfo{}, ErrCodeInterpreterUnsupported
	}
	if err := spec.Validate(); err != nil {
		return CodeContextInfo{}, err
	}
	now := p.now().UTC()
	p.code.mu.Lock()
	evicted := p.code.pruneExpiredLocked(now)
	if len(p.code.contexts) >= maxCodeContextsGlobal {
		p.code.mu.Unlock()
		p.code.closeEvicted(evicted)
		return CodeContextInfo{}, fmt.Errorf("%w: global code interpreter context limit (%d) reached", ErrLimitExceeded, maxCodeContextsGlobal)
	}
	if p.code.countForInstanceLocked(targetID) >= maxCodeContextsPerInstance {
		p.code.mu.Unlock()
		p.code.closeEvicted(evicted)
		return CodeContextInfo{}, fmt.Errorf("%w: target code interpreter context limit (%d) reached", ErrLimitExceeded, maxCodeContextsPerInstance)
	}
	p.code.mu.Unlock()
	p.code.closeEvicted(evicted)

	ctxID, err := newCodeContextID()
	if err != nil {
		return CodeContextInfo{}, err
	}
	kp, err := startPythonKernel(ctx, p.driver, targetID, spec)
	if err != nil {
		return CodeContextInfo{}, err
	}
	managed := &managedCodeContext{
		id:             ctxID,
		instanceID:     targetID,
		spec:           CodeContextSpec{Language: spec.Language, Cwd: spec.Cwd, Env: maps.Clone(spec.Env)},
		createdAt:      now,
		execGate:       make(chan struct{}, 1),
		kernel:         kp,
		runtimeVersion: kp.pythonVer,
		lastUsedAt:     now,
	}
	p.code.mu.Lock()
	if len(p.code.contexts) >= maxCodeContextsGlobal || p.code.countForInstanceLocked(targetID) >= maxCodeContextsPerInstance {
		p.code.mu.Unlock()
		managed.close()
		return CodeContextInfo{}, fmt.Errorf("%w: code interpreter context limit reached", ErrLimitExceeded)
	}
	p.code.contexts[codeContextKey(targetID, ctxID)] = managed
	p.code.mu.Unlock()
	return managed.info(), nil
}

// List returns active code contexts owned by targetID.
func (p *CodeKernelPool) List(targetID string) []CodeContextInfo {
	if p == nil {
		return nil
	}
	return p.code.list(targetID, p.now().UTC())
}

// Execute runs one code cell inside targetID's contextID.
func (p *CodeKernelPool) Execute(ctx context.Context, targetID, contextID string, req CodeExecuteRequest) (CodeExecutionResult, error) {
	if p == nil || p.driver == nil {
		return CodeExecutionResult{}, ErrCodeInterpreterUnsupported
	}
	if err := validateCodeContextID(contextID); err != nil {
		return CodeExecutionResult{}, err
	}
	if err := req.Validate(); err != nil {
		return CodeExecutionResult{}, err
	}
	managed, ok := p.code.get(targetID, contextID, p.now().UTC())
	if !ok {
		return CodeExecutionResult{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	if err := managed.acquire(ctx); err != nil {
		return CodeExecutionResult{}, err
	}
	defer managed.release()

	managed.mu.Lock()
	if managed.closed {
		managed.mu.Unlock()
		return CodeExecutionResult{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	kp := managed.kernel
	managed.mu.Unlock()

	restarted := false
	if kp == nil {
		newKP, err := startPythonKernel(ctx, p.driver, targetID, managed.spec)
		if err != nil {
			return CodeExecutionResult{}, err
		}
		managed.mu.Lock()
		if managed.closed {
			managed.mu.Unlock()
			newKP.close()
			return CodeExecutionResult{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
		}
		managed.kernel = newKP
		managed.runtimeVersion = newKP.pythonVer
		managed.mu.Unlock()
		kp = newKP
		restarted = true
	}

	reqIDBytes := make([]byte, 8)
	_, _ = rand.Read(reqIDBytes)
	reqID := hex.EncodeToString(reqIDBytes)

	timeout := req.Timeout()
	timeoutSec := max(int(timeout/time.Second), 1)
	wireReq, err := json.Marshal(map[string]any{
		"id":              reqID,
		"code":            req.Code,
		"timeout_seconds": timeoutSec,
	})
	if err != nil {
		return CodeExecutionResult{}, fmt.Errorf("marshal code request: %w", err)
	}
	wireReq = append(wireReq, '\n')

	started := p.now()
	hardCtx, hardCancel := context.WithTimeout(ctx, timeout+kernelHardTimeoutGrace)
	defer hardCancel()

	type execOutcome struct {
		frame kernelFrame
		err   error
	}
	doneCh := make(chan execOutcome, 1)
	go func() {
		if _, wErr := kp.proc.Stdin().Write(wireReq); wErr != nil {
			doneCh <- execOutcome{err: wErr}
			return
		}
		for {
			frame, rErr := readKernelFrame(kp.reader, kp.prefix)
			if rErr != nil {
				doneCh <- execOutcome{err: rErr}
				return
			}
			if frame.Event == "result" && frame.ID == reqID {
				doneCh <- execOutcome{frame: frame}
				return
			}
		}
	}()

	var outcome execOutcome
	select {
	case <-hardCtx.Done():
		managed.mu.Lock()
		if managed.kernel == kp {
			managed.kernel = nil
		}
		managed.executionCount++
		count := managed.executionCount
		managed.lastUsedAt = p.now().UTC()
		managed.mu.Unlock()
		kp.close()
		<-doneCh

		if ctx.Err() != nil {
			return CodeExecutionResult{}, ctx.Err()
		}
		return CodeExecutionResult{
			ContextID:       contextID,
			InstanceID:      targetID,
			ExecutionCount:  count,
			TimedOut:        true,
			KernelRestarted: true,
			Error: &CodeExecutionError{
				Name:      "TimeoutError",
				Value:     fmt.Sprintf("code execution exceeded %ds and kernel was terminated", timeoutSec),
				Traceback: "TimeoutError: execution timed out (kernel process terminated)",
			},
			DurationMS: p.now().Sub(started).Milliseconds(),
		}, nil
	case outcome = <-doneCh:
	}

	if outcome.err != nil {
		managed.mu.Lock()
		if managed.kernel == kp {
			managed.kernel = nil
		}
		managed.lastUsedAt = p.now().UTC()
		managed.mu.Unlock()
		kp.close()
		return CodeExecutionResult{}, fmt.Errorf("code interpreter kernel exited unexpectedly: %w", outcome.err)
	}

	managed.mu.Lock()
	managed.executionCount++
	count := managed.executionCount
	managed.lastUsedAt = p.now().UTC()
	managed.mu.Unlock()

	return CodeExecutionResult{
		ContextID:       contextID,
		InstanceID:      targetID,
		ExecutionCount:  count,
		Result:          outcome.frame.Result,
		Stdout:          outcome.frame.Stdout,
		Stderr:          outcome.frame.Stderr,
		Truncated:       outcome.frame.Truncated,
		TimedOut:        outcome.frame.TimedOut,
		KernelRestarted: restarted,
		DisplayData:     outcome.frame.DisplayData,
		Error:           outcome.frame.Error,
		DurationMS:      p.now().Sub(started).Milliseconds(),
	}, nil
}

// Reset restarts the underlying kernel for contextID, clearing memory state.
func (p *CodeKernelPool) Reset(ctx context.Context, targetID, contextID string) (CodeContextInfo, error) {
	if p == nil || p.driver == nil {
		return CodeContextInfo{}, ErrCodeInterpreterUnsupported
	}
	if err := validateCodeContextID(contextID); err != nil {
		return CodeContextInfo{}, err
	}
	managed, ok := p.code.get(targetID, contextID, p.now().UTC())
	if !ok {
		return CodeContextInfo{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	if err := managed.acquire(ctx); err != nil {
		return CodeContextInfo{}, err
	}
	defer managed.release()

	managed.mu.Lock()
	if managed.closed {
		managed.mu.Unlock()
		return CodeContextInfo{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	oldKP := managed.kernel
	managed.kernel = nil
	managed.mu.Unlock()
	oldKP.close()

	newKP, err := startPythonKernel(ctx, p.driver, targetID, managed.spec)
	if err != nil {
		return CodeContextInfo{}, err
	}
	managed.mu.Lock()
	if managed.closed {
		managed.mu.Unlock()
		newKP.close()
		return CodeContextInfo{}, fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	managed.kernel = newKP
	managed.runtimeVersion = newKP.pythonVer
	managed.executionCount = 0
	managed.lastUsedAt = p.now().UTC()
	managed.mu.Unlock()
	return managed.info(), nil
}

// Delete terminates and removes contextID from targetID.
func (p *CodeKernelPool) Delete(targetID, contextID string) error {
	if p == nil || p.driver == nil {
		return ErrCodeInterpreterUnsupported
	}
	if err := validateCodeContextID(contextID); err != nil {
		return err
	}
	managed, ok := p.code.remove(targetID, contextID)
	if !ok {
		return fmt.Errorf("%w: code context %q", ErrNotFound, contextID)
	}
	managed.close()
	return nil
}

// SetOnEvict registers an optional callback invoked whenever an idle code
// context is pruned automatically by the pool.
func (p *CodeKernelPool) SetOnEvict(fn func(targetID, contextID string)) {
	if p == nil {
		return
	}
	p.code.mu.Lock()
	p.code.onEvict = fn
	p.code.mu.Unlock()
}

// CloseTarget immediately terminates all code contexts belonging to targetID.
func (p *CodeKernelPool) CloseTarget(targetID string) {
	if p == nil {
		return
	}
	p.code.closeInstance(targetID)
}

// CloseAll immediately terminates all code contexts managed by the pool.
func (p *CodeKernelPool) CloseAll() {
	if p == nil {
		return
	}
	p.code.mu.Lock()
	all := make([]*managedCodeContext, 0, len(p.code.contexts))
	for k, c := range p.code.contexts {
		delete(p.code.contexts, k)
		all = append(all, c)
	}
	p.code.mu.Unlock()
	for _, c := range all {
		c.close()
	}
}
