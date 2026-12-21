package egress

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const (
	DefaultBridgePort         = 18080
	ContainerEgressBridgePath = "/run/sandbox-egress-bridge"

	maxBridgeConcurrentConns = 64
	bridgeDialUDSTimeout     = 5 * time.Second
)

// ValidateBridgeBinaryELF verifies that path is a clean absolute path pointing
// to a regular, non-symlink Linux ELF executable (rejecting macOS Mach-O or
// shell scripts before container startup).
func ValidateBridgeBinaryELF(path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return errors.New("egress_bridge_binary must be a clean non-root absolute path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat egress_bridge_binary: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("egress_bridge_binary must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o111 == 0 {
		return errors.New("egress_bridge_binary must have executable permissions")
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open egress_bridge_binary: %w", err)
	}
	defer func() { _ = f.Close() }()
	ef, err := elf.NewFile(f)
	if err != nil {
		return errors.New("egress_bridge_binary must be a valid Linux ELF binary (build with GOOS=linux CGO_ENABLED=0)")
	}
	defer func() { _ = ef.Close() }()
	if ef.Class != elf.ELFCLASS64 {
		return errors.New("egress_bridge_binary must be a 64-bit Linux ELF binary")
	}
	if ef.OSABI != elf.ELFOSABI_NONE && ef.OSABI != elf.ELFOSABI_LINUX {
		return fmt.Errorf("egress_bridge_binary has unsupported ELF OSABI %v (want Linux/SysV)", ef.OSABI)
	}
	if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
		return fmt.Errorf("egress_bridge_binary has unsupported ELF type %v (want executable)", ef.Type)
	}
	if ef.Machine != elf.EM_X86_64 && ef.Machine != elf.EM_AARCH64 {
		return fmt.Errorf("egress_bridge_binary has unsupported ELF architecture %v (want amd64 or arm64)", ef.Machine)
	}
	return nil
}

// LoopbackBridge transparently bridges loopback TCP connections inside a
// NetworkMode="none" container to the slot's host-enforced egress UDS.
type LoopbackBridge struct {
	ln      net.Listener
	udsPath string
	sem     chan struct{}

	mu        sync.Mutex
	closed    bool
	conns     map[net.Conn]struct{}
	closedCh  chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// StartLoopbackBridge binds a loopback-only TCP listener on listenAddr and
// forwards accepted connections transparently to udsPath until ctx is canceled
// or Close is called.
func StartLoopbackBridge(ctx context.Context, listenAddr, udsPath string) (*LoopbackBridge, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if udsPath == "" {
		return nil, errors.New("egress UDS path is required")
	}
	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid bridge listen address %q: %w", listenAddr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("bridge listen address %q must be a loopback IP", listenAddr)
	}
	if p, pErr := strconv.Atoi(portStr); pErr != nil || p < 0 || p > 65535 {
		return nil, fmt.Errorf("invalid bridge listen port %q", portStr)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen loopback bridge on %s: %w", listenAddr, err)
	}
	b := &LoopbackBridge{
		ln:       ln,
		udsPath:  udsPath,
		sem:      make(chan struct{}, maxBridgeConcurrentConns),
		conns:    make(map[net.Conn]struct{}),
		closedCh: make(chan struct{}),
	}

	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = b.Close()
			case <-b.closedCh:
			}
		}()
	}
	b.wg.Add(1)
	go b.acceptLoop()
	return b, nil
}

// Addr returns the bound loopback TCP address.
func (b *LoopbackBridge) Addr() string {
	if b == nil || b.ln == nil {
		return ""
	}
	return b.ln.Addr().String()
}

// Close stops accepting new connections, closes all active bridged sockets,
// and waits for active forwarding goroutines to exit.
func (b *LoopbackBridge) Close() error {
	if b == nil {
		return nil
	}
	var closeErr error
	b.closeOnce.Do(func() {
		close(b.closedCh)
		b.mu.Lock()
		b.closed = true
		active := make([]net.Conn, 0, len(b.conns))
		for c := range b.conns {
			active = append(active, c)
		}
		b.conns = nil
		b.mu.Unlock()
		closeErr = b.ln.Close()
		for _, c := range active {
			_ = c.Close()
		}
	})
	b.wg.Wait()
	return closeErr
}

func (b *LoopbackBridge) trackConn(c net.Conn) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	b.conns[c] = struct{}{}
	return true
}

func (b *LoopbackBridge) untrackConn(c net.Conn) {
	b.mu.Lock()
	delete(b.conns, c)
	b.mu.Unlock()
}

func (b *LoopbackBridge) acceptLoop() {
	defer b.wg.Done()
	for {
		clientConn, err := b.ln.Accept()
		if err != nil {
			return
		}
		select {
		case b.sem <- struct{}{}:
		default:
			_ = clientConn.Close()
			continue
		}
		if !b.trackConn(clientConn) {
			<-b.sem
			_ = clientConn.Close()
			continue
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			defer func() { <-b.sem }()
			defer func() {
				b.untrackConn(clientConn)
				_ = clientConn.Close()
			}()
			b.bridgeOne(clientConn)
		}()
	}
}

func (b *LoopbackBridge) bridgeOne(clientConn net.Conn) {
	udsConn, err := net.DialTimeout("unix", b.udsPath, bridgeDialUDSTimeout)
	if err != nil {
		return
	}
	if !b.trackConn(udsConn) {
		_ = udsConn.Close()
		return
	}
	defer func() {
		b.untrackConn(udsConn)
		_ = udsConn.Close()
	}()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(udsConn, clientConn)
		if uc, ok := udsConn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, udsConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	_ = clientConn.Close()
	_ = udsConn.Close()
	<-done
}
