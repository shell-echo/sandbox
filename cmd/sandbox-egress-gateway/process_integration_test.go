//go:build integration

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/shell-echo/sandbox/internal/egresscore"
	"github.com/shell-echo/sandbox/internal/egressgateway"
)

func TestSandboxEgressGatewayContainerProcessLifecycleAndEnforcement(t *testing.T) {
	if os.Getenv("SANDBOX_DOCKER_INTEGRATION") != "1" {
		t.Skip("set SANDBOX_DOCKER_INTEGRATION=1 to run Docker egress gateway integration tests")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("SANDBOX_DOCKER_INTEGRATION=1 is set but docker CLI was not found in PATH: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// 1. Detect Docker daemon architecture so the scratch image runs natively on
	// both amd64 Linux CI runners and arm64 Apple Silicon Docker Desktop.
	goArch := detectDockerGoArch(t, ctx)

	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "sandbox-egress-gateway")
	buildCmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goArch)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("cross-compile linux/%s sandbox-egress-gateway: %v\n%s", goArch, err, string(out))
	}

	dockerfile := strings.Join([]string{
		"FROM scratch",
		"COPY sandbox-egress-gateway /sandbox-egress-gateway",
		"USER 65532:65532",
		`ENTRYPOINT ["/sandbox-egress-gateway"]`,
		`CMD ["serve"]`,
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(tmpDir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatalf("write scratch Dockerfile: %v", err)
	}

	suffix := randomHexSuffix(t)
	imageTag := "sandbox-egress-gw-it:" + suffix
	netName := "sandbox-egress-gw-net-" + suffix
	ctrName := "sandbox-egress-gw-ctr-" + suffix

	// Register cleanups BEFORE creating each resource so partial creation
	// failures never leak containers, networks, or images (LIFO order:
	// container -> network -> image).
	t.Cleanup(func() {
		cleanupDockerResource(t, "image", imageTag, "rmi", "-f", imageTag)
	})
	runDocker(t, ctx, "build", "-q", "-t", imageTag, tmpDir)

	t.Cleanup(func() {
		cleanupDockerResource(t, "network", netName, "network", "rm", netName)
	})
	gwIP := createPrivateDockerNetwork(t, ctx, netName)

	leaseID := "lease-proc-it-" + suffix
	encodedCfg, err := egressgateway.EncodeConfig(egressgateway.Config{
		GatewayAddress:      gwIP.String(),
		LeaseID:             leaseID,
		TenantID:            "tenant-proc-it",
		WorkspaceID:         "ws-proc-it",
		SlotID:              "slot-proc-it",
		DrainTimeoutSeconds: 4,
		Policy: egresscore.PolicySpec{
			Ref:          "allowlist-proc-it",
			Mode:         egresscore.ModeAllowlist,
			AllowedHosts: []string{"allowed.example.test"},
			DeniedHosts:  []string{"blocked.example.test"},
			AllowedPorts: []uint16{80, 443},
			Limits: egresscore.Limits{
				MaxDNSQPS:     200,
				MaxConnectQPS: 500, // Keep well above 32 pending TLS slots so capacity cap fires first.
			},
		},
	})
	if err != nil {
		t.Fatalf("EncodeConfig: %v", err)
	}

	t.Cleanup(func() {
		cleanupDockerResource(t, "container", ctrName, "rm", "-f", ctrName)
	})
	runDocker(t, ctx,
		"run", "-d",
		"--name", ctrName,
		"--network", netName,
		"--ip", gwIP.String(),
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--user", "65532:65532",
		"--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
		"-p", "127.0.0.1::53/udp",
		"-p", "127.0.0.1::53/tcp",
		"-p", "127.0.0.1::80/tcp",
		"-p", "127.0.0.1::443/tcp",
		"-e", egressgateway.ConfigEnvironment+"="+encodedCfg,
		imageTag, "serve",
	)

	// 2. Wait for the real in-container healthcheck binary to report ready, and
	// wait for its lone :443 TCP readiness probe to finish emitting
	// missing_or_invalid_sni before Step 3 so baselineInvalidSNI is fixed.
	waitUntil(t, 15*time.Second, "in-container sandbox-egress-gateway healthcheck", func() bool {
		hcCtx, hcCancel := context.WithTimeout(ctx, 5*time.Second)
		defer hcCancel()
		return exec.CommandContext(hcCtx, "docker", "exec", ctrName, "/sandbox-egress-gateway", "healthcheck").Run() == nil
	})
	baselineInvalidSNI := 0
	waitUntil(t, 3*time.Second, "healthcheck :443 probe missing_or_invalid_sni audit flush", func() bool {
		got := countAuditEvents(parseContainerAuditEvents(t, ctx, ctrName), isMissingSNIAudit)
		if got >= 1 {
			baselineInvalidSNI = got
			return true
		}
		return false
	})

	dnsUDPAddr := dockerPublishedAddr(t, ctx, ctrName, "53/udp")
	dnsTCPAddr := dockerPublishedAddr(t, ctx, ctrName, "53/tcp")
	httpAddr := dockerPublishedAddr(t, ctx, ctrName, "80/tcp")
	tlsAddr := dockerPublishedAddr(t, ctx, ctrName, "443/tcp")

	// 3. Real DNS UDP + TCP policy verification (:53).
	for _, proto := range []string{"udp", "tcp"} {
		addr := dnsUDPAddr
		if proto == "tcp" {
			addr = dnsTCPAddr
		}
		allowResp := sendDNSAQuery(t, proto, addr, "allowed.example.test.")
		if allowResp.Header.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("DNS %s allowed host rcode = %v, want NOERROR", proto, allowResp.Header.RCode)
		}
		if len(allowResp.Answers) != 1 {
			t.Fatalf("DNS %s allowed host answer count = %d, want 1", proto, len(allowResp.Answers))
		}
		aRec, ok := allowResp.Answers[0].Body.(*dnsmessage.AResource)
		if !ok || netip.AddrFrom4(aRec.A) != gwIP {
			t.Fatalf("DNS %s allowed host A record = %v, want synthetic gateway IP %s", proto, allowResp.Answers[0].Body, gwIP)
		}

		denyResp := sendDNSAQuery(t, proto, addr, "blocked.example.test.")
		if denyResp.Header.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("DNS %s blocked host rcode = %v, want REFUSED", proto, denyResp.Header.RCode)
		}
	}

	// 4. Real HTTP (:80) policy denial verification.
	httpResp := sendRawHTTPRequest(t, httpAddr, "GET /probe HTTP/1.1\r\nHost: blocked.example.test\r\nConnection: close\r\n\r\n")
	if httpResp.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTP blocked host status = %d, want 403", httpResp.StatusCode)
	}

	// 5. Real TLS (:443) SNI policy denial verification (verify exact policy_denied
	// audit event so transport errors cannot masquerade as policy denial).
	if err := dialTLSClientHello(tlsAddr, "blocked.example.test", 2*time.Second); err == nil {
		t.Fatal("expected TLS handshake for blocked.example.test to fail, got nil")
	}
	waitUntil(t, 3*time.Second, "initial TLS SNI policy_denied audit for blocked.example.test", func() bool {
		for _, ev := range parseContainerAuditEvents(t, ctx, ctrName) {
			if ev.Proto == "tls" && ev.Port == egressgateway.TLSPort && ev.Host == "blocked.example.test" && ev.SNI == "blocked.example.test" && ev.Decision == egresscore.DecisionDeny && ev.Reason == "policy_denied" {
				return true
			}
		}
		return false
	})

	// 6. Phase A — Exact 32-connection Slowloris pending TLS saturation, burst
	// rate-limited audit, and admission recovery (isolated from SIGTERM phase).
	const pendingCap = 32
	phaseAStart := time.Now()
	heldPhaseA := dialPartialTLSBatch(t, tlsAddr, pendingCap)
	defer closeConns(heldPhaseA)

	// Allow all 32 host-proxied TCP connections to finish crossing into the
	// container's Accept/TryAdmit loop and simultaneously assert none were
	// prematurely rejected (proving capacity >= 32 before sending excess probes).
	assertAllConnsStillOpen(t, heldPhaseA, 150*time.Millisecond, "Phase A pre-burst 32-conn admission")
	if premature := countAuditEvents(parseContainerAuditEvents(t, ctx, ctrName), func(ev egresscore.AuditEvent) bool {
		return ev.Reason == "pending_tls_limit"
	}); premature != 0 {
		t.Fatalf("expected 0 pending_tls_limit audits for exact %d connections, got %d", pendingCap, premature)
	}

	// Send a rapid burst of 5 excess probes within a single 1s rate-limit window;
	// every probe beyond 32 must be rejected promptly by pendingTLSRegistry.
	const burstProbes = 5
	burstStart := time.Now()
	for i := 0; i < burstProbes; i++ {
		if !probeRejectedPromptly(tlsAddr, 500*time.Millisecond) {
			t.Fatalf("burst excess probe %d/%d was not rejected promptly at pending TLS cap (logs:\n%s)",
				i+1, burstProbes, containerLogs(t, ctx, ctrName))
		}
	}
	burstElapsed := time.Since(burstStart)

	// Prove capacity is EXACTLY 32 (not <=31): all 32 originally dialed sockets
	// must STILL be open on the gateway right after the excess burst is rejected.
	assertAllConnsStillOpen(t, heldPhaseA, 40*time.Millisecond, "Phase A post-burst 32-conn saturation")
	if elapsed := time.Since(phaseAStart); elapsed >= 3500*time.Millisecond {
		t.Fatalf("Phase A saturation took %v, too close to 5s proxyHeaderTimeout", elapsed)
	}

	// Wait until at least one burst pending_tls_limit audit has flushed through
	// the single FIFO critical audit queue, and verify no unexpected
	// missing_or_invalid_sni events occurred during Steps 3-6 saturation.
	waitUntil(t, 2*time.Second, "initial burst pending_tls_limit audit flush", func() bool {
		evList := parseContainerAuditEvents(t, ctx, ctrName)
		if countAuditEvents(evList, isPendingTLSLimitAudit) >= 1 {
			if got := countAuditEvents(evList, isMissingSNIAudit); got != baselineInvalidSNI {
				t.Fatalf("unexpected missing_or_invalid_sni count before Phase A slot release: got %d, want %d",
					got, baselineInvalidSNI)
			}
			return true
		}
		return false
	})

	// Release 2 slots and wait for the strict happens-before server-side barrier:
	// handleTLS calls pending.ReleasePending(client) BEFORE emitting
	// missing_or_invalid_sni, so observing baselineInvalidSNI+2 proves both
	// pending slots are already freed in pendingTLSRegistry.
	closeConns(heldPhaseA[len(heldPhaseA)-2:])
	heldPhaseA = heldPhaseA[:len(heldPhaseA)-2]
	waitUntil(t, 2*time.Second, "server-side release of 2 Phase A pending TLS slots", func() bool {
		got := countAuditEvents(parseContainerAuditEvents(t, ctx, ctrName), isMissingSNIAudit)
		if got > baselineInvalidSNI+2 {
			t.Fatalf("unexpected extra missing_or_invalid_sni audits while 30 Phase A conns remain held: got %d, want %d",
				got, baselineInvalidSNI+2)
		}
		return got == baselineInvalidSNI+2
	})

	// Send a SINGLE deterministic recovery ClientHello (no retry loop, so
	// recovery can never contribute additional pending_tls_limit events).
	if err := dialTLSClientHello(tlsAddr, "recovery.blocked.example.test", 2*time.Second); err == nil {
		t.Fatal("expected recovery TLS handshake for recovery.blocked.example.test to fail, got nil")
	}
	var recoveryEvents []egresscore.AuditEvent
	recoveryIdx := -1
	waitUntil(t, 2*time.Second, "TLS admission recovery audit for recovery.blocked.example.test", func() bool {
		evList := parseContainerAuditEvents(t, ctx, ctrName)
		for idx, ev := range evList {
			if ev.Proto == "tls" && ev.Port == egressgateway.TLSPort && ev.Host == "recovery.blocked.example.test" && ev.SNI == "recovery.blocked.example.test" && ev.Decision == egresscore.DecisionDeny && ev.Reason == "policy_denied" {
				recoveryEvents = evList
				recoveryIdx = idx
				return true
			}
		}
		return false
	})

	// Prove recovery happened strictly due to our 2 released slots (not natural 5s
	// timeout): the remaining 30 held sockets must STILL be open AND total Phase A
	// duration (including recovery) must stay strictly below 3.5s.
	assertAllConnsStillOpen(t, heldPhaseA, 40*time.Millisecond, "Phase A remaining 30 conns after recovery")
	if elapsed := time.Since(phaseAStart); elapsed >= 3500*time.Millisecond {
		t.Fatalf("Phase A (including recovery) took %v, cannot distinguish slot release from 5s proxyHeaderTimeout", elapsed)
	}

	// Using FIFO ordering prior to recoveryIdx, verify the 5-probe burst emitted
	// within [1, burstProbes] pending_tls_limit audits unconditionally and stayed
	// strictly below burstProbes when completed inside a single 1s window.
	burstPendingCount := countAuditEvents(recoveryEvents[:recoveryIdx], isPendingTLSLimitAudit)
	if burstPendingCount < 1 || burstPendingCount > burstProbes {
		t.Fatalf("expected pending_tls_limit count in [1, %d] prior to recovery event, got %d", burstProbes, burstPendingCount)
	}
	if burstElapsed < time.Second && burstPendingCount >= burstProbes {
		t.Fatalf("expected rate-limited pending_tls_limit audit (< %d events in %v), got %d", burstProbes, burstElapsed, burstPendingCount)
	}

	// Cleanly close all remaining Phase-A sockets and wait for the strict
	// happens-before server-side release barrier (handleTLS calls
	// pending.ReleasePending before emitting missing_or_invalid_sni, so
	// baselineInvalidSNI+pendingCap proves all 32 Phase A slots are freed)
	// before Phase B dials.
	closeConns(heldPhaseA)
	heldPhaseA = nil
	waitUntil(t, 3*time.Second, "server-side release of all 32 Phase A pending TLS slots", func() bool {
		got := countAuditEvents(parseContainerAuditEvents(t, ctx, ctrName), isMissingSNIAudit)
		if got > baselineInvalidSNI+pendingCap {
			t.Fatalf("unexpected extra missing_or_invalid_sni audits after Phase A close: got %d, want %d",
				got, baselineInvalidSNI+pendingCap)
		}
		return got == baselineInvalidSNI+pendingCap
	})

	// 7. Phase B — Fresh pending TLS batch + unambiguous immediate SIGTERM
	// teardown. Establish fresh sockets right before SIGTERM so every socket has
	// >3.5s of natural 5s proxyHeaderTimeout left; require peer closure within 1.5s.
	const sigtermPendingBatch = 8
	phaseBStart := time.Now()
	heldPhaseB := dialPartialTLSBatch(t, tlsAddr, sigtermPendingBatch)
	defer closeConns(heldPhaseB)

	assertAllConnsStillOpen(t, heldPhaseB, 150*time.Millisecond, "Phase B pre-SIGTERM liveness")
	if elapsed := time.Since(phaseBStart); elapsed >= 1500*time.Millisecond {
		t.Fatalf("Phase B pre-SIGTERM setup took %v, leaving insufficient margin before 5s proxyHeaderTimeout", elapsed)
	}

	var readWG sync.WaitGroup
	readErrs := make([]error, len(heldPhaseB))
	for i, c := range heldPhaseB {
		readWG.Add(1)
		go func(idx int, conn net.Conn) {
			defer readWG.Done()
			_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			var b [1]byte
			_, err := conn.Read(b[:])
			readErrs[idx] = err
		}(i, c)
	}

	runDocker(t, ctx, "kill", "--signal=SIGTERM", ctrName)

	readWG.Wait()
	for i, rerr := range readErrs {
		if !isPeerClosedErr(rerr) {
			t.Fatalf("fresh pending TLS socket %d did not close with EOF/ECONNRESET within 1.5s on SIGTERM: err=%v", i, rerr)
		}
	}

	exitOut := strings.TrimSpace(runDocker(t, ctx, "wait", ctrName))
	phaseBElapsed := time.Since(phaseBStart)
	if exitOut != "0" {
		logs := containerLogs(t, ctx, ctrName)
		t.Fatalf("gateway container exited %q on SIGTERM, want 0 (phaseB=%v)\nlogs:\n%s", exitOut, phaseBElapsed, logs)
	}
	if phaseBElapsed >= 3500*time.Millisecond {
		t.Fatalf("Phase B (dial + SIGTERM teardown) took %v, must stay strictly below 5s proxyHeaderTimeout", phaseBElapsed)
	}

	// 8. Parse EVERY stderr line as valid JSON AuditEvent and verify required evidence.
	events := parseContainerAuditEvents(t, ctx, ctrName)
	var dnsDenyCount, httpDenyCount, initialTLSDenyCount, recoveryCount, shutdownCount int
	finalRecoveryIdx := -1
	shutdownIdx := -1
	for idx, ev := range events {
		if ev.LeaseID != leaseID {
			t.Fatalf("unexpected lease_id in audit event: %+v", ev)
		}
		if ev.TenantID != "tenant-proc-it" || ev.WorkspaceID != "ws-proc-it" || ev.SlotID != "slot-proc-it" {
			t.Fatalf("unexpected scope metadata in audit event: %+v", ev)
		}
		if ev.Reason == "worker_drain_timeout" {
			t.Fatalf("unexpected worker_drain_timeout audit event: %+v", ev)
		}
		if ev.Reason == "pending_tls_limit" {
			if !isPendingTLSLimitAudit(ev) {
				t.Fatalf("malformed pending_tls_limit audit event: %+v", ev)
			}
			continue
		}
		if ev.Reason == string(egresscore.ReasonGatewayShutdown) {
			if ev.Proto != "gateway" || ev.Decision != egresscore.DecisionRevoke || ev.BytesTx != 0 || ev.BytesRx != 0 {
				t.Fatalf("malformed gateway_shutdown audit event: %+v", ev)
			}
			shutdownCount++
			shutdownIdx = idx
			continue
		}
		switch {
		case ev.Proto == "dns" && ev.Port == egressgateway.DNSPort && ev.Host == "blocked.example.test" && ev.Decision == egresscore.DecisionDeny && ev.Reason == "policy_denied":
			dnsDenyCount++
		case ev.Proto == "http" && ev.Port == egressgateway.HTTPPort && ev.Host == "blocked.example.test" && ev.Decision == egresscore.DecisionDeny && ev.Reason == "policy_denied":
			httpDenyCount++
		case ev.Proto == "tls" && ev.Port == egressgateway.TLSPort && ev.Host == "blocked.example.test" && ev.SNI == "blocked.example.test" && ev.Decision == egresscore.DecisionDeny && ev.Reason == "policy_denied":
			initialTLSDenyCount++
		case ev.Proto == "tls" && ev.Port == egressgateway.TLSPort && ev.Host == "recovery.blocked.example.test" && ev.SNI == "recovery.blocked.example.test" && ev.Decision == egresscore.DecisionDeny && ev.Reason == "policy_denied":
			if finalRecoveryIdx < 0 {
				finalRecoveryIdx = idx
			}
			recoveryCount++
		}
	}
	if dnsDenyCount != 2 || httpDenyCount != 1 || initialTLSDenyCount != 1 || recoveryCount != 1 {
		t.Fatalf("unexpected required denial counts: dnsDeny=%d (want 2) httpDeny=%d (want 1) initialTLSDeny=%d (want 1) recoveryTLSDeny=%d (want 1) (total=%d)",
			dnsDenyCount, httpDenyCount, initialTLSDenyCount, recoveryCount, len(events))
	}
	if shutdownCount != 1 || shutdownIdx != len(events)-1 {
		t.Fatalf("expected unique gateway_shutdown as final audit event (idx=%d, count=%d, total=%d)",
			shutdownIdx, shutdownCount, len(events))
	}
	finalBurstPending := countAuditEvents(events[:finalRecoveryIdx], isPendingTLSLimitAudit)
	totalPendingLimit := countAuditEvents(events, isPendingTLSLimitAudit)
	if totalPendingLimit != finalBurstPending {
		t.Fatalf("unexpected pending_tls_limit audits after recovery event: before=%d total=%d", finalBurstPending, totalPendingLimit)
	}
	if finalBurstPending < 1 || finalBurstPending > burstProbes {
		t.Fatalf("post-flush audit check: expected pending_tls_limit count in [1, %d] prior to recovery event, got %d", burstProbes, finalBurstPending)
	}
	if burstElapsed < time.Second && finalBurstPending >= burstProbes {
		t.Fatalf("post-flush audit check: expected rate-limited pending_tls_limit (< %d in %v), got %d", burstProbes, burstElapsed, finalBurstPending)
	}
	totalMissingSNI := countAuditEvents(events, isMissingSNIAudit)
	wantMissingSNI := baselineInvalidSNI + pendingCap + sigtermPendingBatch
	if totalMissingSNI != wantMissingSNI {
		t.Fatalf("post-flush audit check: missing_or_invalid_sni count = %d, want %d (baseline=%d + phaseA=%d + phaseB=%d)",
			totalMissingSNI, wantMissingSNI, baselineInvalidSNI, pendingCap, sigtermPendingBatch)
	}
}

func isPendingTLSLimitAudit(ev egresscore.AuditEvent) bool {
	return ev.Proto == "tls" &&
		ev.Port == egressgateway.TLSPort &&
		ev.Decision == egresscore.DecisionQuotaExceeded &&
		ev.Reason == "pending_tls_limit" &&
		ev.BytesTx == 0 &&
		ev.BytesRx == 0
}

func isMissingSNIAudit(ev egresscore.AuditEvent) bool {
	return ev.Proto == "tls" &&
		ev.Port == egressgateway.TLSPort &&
		ev.Decision == egresscore.DecisionDeny &&
		ev.Reason == "missing_or_invalid_sni"
}

func dialPartialTLSBatch(t *testing.T, addr string, count int) []net.Conn {
	t.Helper()
	conns := make([]net.Conn, count)
	errs := make([]error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
			if err != nil {
				errs[idx] = err
				return
			}
			_ = c.SetWriteDeadline(time.Now().Add(1 * time.Second))
			if _, err := c.Write([]byte{0x16}); err != nil {
				_ = c.Close()
				errs[idx] = err
				return
			}
			_ = c.SetWriteDeadline(time.Time{})
			conns[idx] = c
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			closeConns(conns)
			t.Fatalf("dial partial TLS conn %d/%d: %v", i+1, count, err)
		}
	}
	return conns
}

func probeRejectedPromptly(addr string, timeout time.Duration) bool {
	probe, err := net.DialTimeout("tcp4", addr, timeout)
	if err != nil {
		return false
	}
	defer probe.Close()
	_ = probe.SetDeadline(time.Now().Add(timeout))
	// Write one partial TLS record byte so userland port-forwarding proxies
	// (e.g., Docker Desktop on macOS) eagerly establish the backend socket.
	if _, writeErr := probe.Write([]byte{0x16}); writeErr != nil {
		return isPeerWriteClosedErr(writeErr)
	}
	var one [1]byte
	_, readErr := probe.Read(one[:])
	return isPeerClosedErr(readErr)
}

func assertAllConnsStillOpen(t *testing.T, conns []net.Conn, checkWindow time.Duration, label string) {
	t.Helper()
	errs := make([]error, len(conns))
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Add(1)
		go func(idx int, conn net.Conn) {
			defer wg.Done()
			_ = conn.SetReadDeadline(time.Now().Add(checkWindow))
			var b [1]byte
			_, err := conn.Read(b[:])
			_ = conn.SetReadDeadline(time.Time{})
			errs[idx] = err
		}(i, c)
	}
	wg.Wait()
	for i, err := range errs {
		if !isTimeoutErr(err) {
			t.Fatalf("%s: held conn %d closed unexpectedly before deadline: err=%v", label, i, err)
		}
	}
}

func closeConns(conns []net.Conn) {
	for _, c := range conns {
		if c != nil {
			_ = c.Close()
		}
	}
}

func countAuditEvents(events []egresscore.AuditEvent, pred func(egresscore.AuditEvent) bool) int {
	n := 0
	for _, ev := range events {
		if pred(ev) {
			n++
		}
	}
	return n
}

func cleanupDockerResource(t *testing.T, kind, name string, args ...string) {
	t.Helper()
	cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cleanCancel()
	cmd := exec.CommandContext(cleanCtx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return
	}
	if isDockerResourceAbsent(kind, name, string(out)) {
		return
	}
	t.Errorf("cleanup docker %s %s failed: %v\n%s", kind, name, err, string(out))
}

func isDockerResourceAbsent(kind, name, out string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	var nonEmpty []string
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			nonEmpty = append(nonEmpty, ln)
		}
	}
	if len(nonEmpty) != 1 {
		return false
	}
	q := regexp.QuoteMeta(name)
	var pattern string
	switch kind {
	case "container":
		pattern = `^(?i:error(?:\s+response\s+from\s+daemon)?:\s*)?(?i:no such container:\s*)` + q + `$`
	case "network":
		pattern = `^(?i:error(?:\s+response\s+from\s+daemon)?:\s*)?(?:(?i:network\s+)` + q + `(?i:\s+not found)|(?i:no such network:\s*)` + q + `)$`
	case "image":
		pattern = `^(?i:error(?:\s+response\s+from\s+daemon)?:\s*)?(?i:no such image:\s*)` + q + `$`
	default:
		return false
	}
	return regexp.MustCompile(pattern).MatchString(nonEmpty[0])
}

func TestIsDockerResourceAbsent(t *testing.T) {
	cases := []struct {
		name string
		kind string
		res  string
		out  string
		want bool
	}{
		{
			name: "exact container absence",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "Error response from daemon: No such container: sandbox-egress-gw-ctr-12345678\n",
			want: true,
		},
		{
			name: "boilerplate case variation accepted",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "ERROR RESPONSE FROM DAEMON: no such container: sandbox-egress-gw-ctr-12345678\n",
			want: true,
		},
		{
			name: "prefixless error accepted",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "No such container: sandbox-egress-gw-ctr-12345678",
			want: true,
		},
		{
			name: "crlf line endings accepted",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "Error response from daemon: No such container: sandbox-egress-gw-ctr-12345678\r\n",
			want: true,
		},
		{
			name: "regex metacharacters matched literally",
			kind: "image",
			res:  "registry.local/sandbox.gw+1:v1.0",
			out:  "Error response from daemon: No such image: registry.local/sandbox.gw+1:v1.0\n",
			want: true,
		},
		{
			name: "regex metacharacter dot does not act as wildcard",
			kind: "image",
			res:  "registry.local/sandbox.gw+1:v1.0",
			out:  "Error response from daemon: No such image: registryXlocal/sandboxXgw+1:v1X0\n",
			want: false,
		},
		{
			name: "container suffix mismatch rejected",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "Error response from daemon: No such container: sandbox-egress-gw-ctr-12345678-extra\n",
			want: false,
		},
		{
			name: "container case mismatch rejected",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "Error response from daemon: No such container: SANDBOX-egress-gw-ctr-12345678\n",
			want: false,
		},
		{
			name: "exact network not found",
			kind: "network",
			res:  "sandbox-egress-gw-net-12345678",
			out:  "Error response from daemon: network sandbox-egress-gw-net-12345678 not found\n",
			want: true,
		},
		{
			name: "exact no such network",
			kind: "network",
			res:  "sandbox-egress-gw-net-12345678",
			out:  "Error: No such network: sandbox-egress-gw-net-12345678\n",
			want: true,
		},
		{
			name: "network not found case mismatch rejected",
			kind: "network",
			res:  "sandbox-egress-gw-net-12345678",
			out:  "Error response from daemon: network SANDBOX-egress-gw-net-12345678 not found\n",
			want: false,
		},
		{
			name: "no such network case mismatch rejected",
			kind: "network",
			res:  "sandbox-egress-gw-net-12345678",
			out:  "Error: No such network: SANDBOX-egress-gw-net-12345678\n",
			want: false,
		},
		{
			name: "network suffix mismatch rejected",
			kind: "network",
			res:  "sandbox-egress-gw-net-12345678",
			out:  "Error response from daemon: network sandbox-egress-gw-net-12345678-other not found\n",
			want: false,
		},
		{
			name: "exact image absence",
			kind: "image",
			res:  "sandbox-egress-gw-it:12345678",
			out:  "Error response from daemon: No such image: sandbox-egress-gw-it:12345678\n",
			want: true,
		},
		{
			name: "image case mismatch rejected",
			kind: "image",
			res:  "sandbox-egress-gw-it:12345678",
			out:  "Error response from daemon: No such image: SANDBOX-egress-gw-it:12345678\n",
			want: false,
		},
		{
			name: "image suffix mismatch rejected",
			kind: "image",
			res:  "sandbox-egress-gw-it:12345678",
			out:  "Error response from daemon: No such image: sandbox-egress-gw-it:123456789\n",
			want: false,
		},
		{
			name: "wrong resource kind rejected",
			kind: "network",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "Error response from daemon: No such container: sandbox-egress-gw-ctr-12345678\n",
			want: false,
		},
		{
			name: "unknown resource kind rejected",
			kind: "volume",
			res:  "sandbox-egress-gw-vol-12345678",
			out:  "Error response from daemon: No such volume: sandbox-egress-gw-vol-12345678\n",
			want: false,
		},
		{
			name: "empty output rejected",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "",
			want: false,
		},
		{
			name: "whitespace only output rejected",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "  \r\n\t ",
			want: false,
		},
		{
			name: "empty resource name rejected",
			kind: "container",
			res:  "",
			out:  "Error response from daemon: No such container: \n",
			want: false,
		},
		{
			name: "same-line trailing error text rejected",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "Error response from daemon: No such container: sandbox-egress-gw-ctr-12345678: permission denied\n",
			want: false,
		},
		{
			name: "multiline mixed error rejected",
			kind: "container",
			res:  "sandbox-egress-gw-ctr-12345678",
			out:  "Error response from daemon: No such container: sandbox-egress-gw-ctr-12345678\npermission denied\n",
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDockerResourceAbsent(tc.kind, tc.res, tc.out); got != tc.want {
				t.Fatalf("isDockerResourceAbsent(%q, %q, %q) = %v, want %v", tc.kind, tc.res, tc.out, got, tc.want)
			}
		})
	}
}

func detectDockerGoArch(t *testing.T, ctx context.Context) string {
	t.Helper()
	arch := strings.TrimSpace(runDocker(t, ctx, "info", "--format", "{{.Architecture}}"))
	switch arch {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	default:
		t.Fatalf("unsupported Docker daemon architecture %q", arch)
		return ""
	}
}

// createPrivateDockerNetwork creates an ephemeral bridge network with an
// explicit user-configured private /29 subnet (required by Docker Engine / Moby
// v24-v28 whenever containers request a static --ip) and returns a free IPv4
// address inside that subnet.
func createPrivateDockerNetwork(t *testing.T, ctx context.Context, netName string) netip.Addr {
	t.Helper()
	var lastOut string
	var lastErr error
	for attempt := 0; attempt < 16; attempt++ {
		var rnd [3]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			t.Fatalf("generate random subnet bytes: %v", err)
		}
		// Pick a random /29 inside 10.240.0.0/12 (RFC 1918 private space).
		b1 := 240 + (rnd[0] & 0x0f)
		b2 := rnd[1]
		b3 := rnd[2] & 0xf8
		cidr := fmt.Sprintf("10.%d.%d.%d/29", b1, b2, b3)

		cmd := exec.CommandContext(ctx, "docker", "network", "create", "--subnet", cidr, netName)
		out, err := cmd.CombinedOutput()
		if err != nil {
			lastOut = string(out)
			lastErr = err
			lower := strings.ToLower(lastOut)
			if strings.Contains(lower, "overlap") || strings.Contains(lower, "in use") {
				continue
			}
			t.Fatalf("docker network create --subnet %s %s failed: %v\n%s", cidr, netName, err, lastOut)
		}

		prefix := netip.MustParsePrefix(cidr)
		gwRaw := strings.TrimSpace(runDocker(t, ctx, "network", "inspect", "--format", "{{(index .IPAM.Config 0).Gateway}}", netName))
		gw, _ := netip.ParseAddr(gwRaw)
		// /29 has 6 usable host addresses (.1..6); pick first host != gateway.
		cand := prefix.Addr().Next()
		for i := 0; i < 6; i++ {
			if prefix.Contains(cand) && cand != gw && cand.IsPrivate() {
				return cand
			}
			cand = cand.Next()
		}
		t.Fatalf("failed to pick usable container IPv4 inside %s (gateway=%s)", cidr, gwRaw)
	}
	t.Fatalf("failed to allocate non-overlapping /29 Docker subnet after 16 attempts: %v\n%s", lastErr, lastOut)
	return netip.Addr{}
}

func dockerPublishedAddr(t *testing.T, ctx context.Context, ctrName, containerPort string) string {
	t.Helper()
	out := strings.TrimSpace(runDocker(t, ctx, "port", ctrName, containerPort))
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "127.0.0.1:") {
			return line
		}
	}
	t.Fatalf("failed to resolve published 127.0.0.1 address for %s: %q", containerPort, out)
	return ""
}

func sendDNSAQuery(t *testing.T, proto, addr, fqdn string) dnsmessage.Message {
	t.Helper()
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		t.Fatalf("dnsmessage.NewName(%q): %v", fqdn, err)
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack DNS query: %v", err)
	}

	var respWire []byte
	if proto == "udp" {
		conn, err := net.DialTimeout("udp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial UDP DNS %s: %v", addr, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(wire); err != nil {
			t.Fatalf("write UDP DNS: %v", err)
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read UDP DNS: %v", err)
		}
		respWire = buf[:n]
	} else {
		conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial TCP DNS %s: %v", addr, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		framed := make([]byte, 2+len(wire))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(wire)))
		copy(framed[2:], wire)
		if _, err := conn.Write(framed); err != nil {
			t.Fatalf("write TCP DNS: %v", err)
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			t.Fatalf("read TCP DNS length: %v", err)
		}
		respWire = make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
		if _, err := io.ReadFull(conn, respWire); err != nil {
			t.Fatalf("read TCP DNS body: %v", err)
		}
	}

	var parsed dnsmessage.Message
	if err := parsed.Unpack(respWire); err != nil {
		t.Fatalf("unpack DNS %s response: %v", proto, err)
	}
	return parsed
}

func sendRawHTTPRequest(t *testing.T, addr, req string) *http.Response {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial HTTP %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write raw HTTP request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read HTTP response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp
}

func dialTLSClientHello(addr, sni string, timeout time.Duration) error {
	raw, err := net.DialTimeout("tcp4", addr, timeout)
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // test sends ClientHello to transparent SNI gateway
	})
	return tlsConn.Handshake()
}

func parseContainerAuditEvents(t *testing.T, ctx context.Context, ctrName string) []egresscore.AuditEvent {
	t.Helper()
	raw := containerLogs(t, ctx, ctrName)
	var events []egresscore.AuditEvent
	for idx, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev egresscore.AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("container stderr line %d is not valid JSON AuditEvent (%q): %v", idx+1, line, err)
		}
		events = append(events, ev)
	}
	return events
}

func containerLogs(t *testing.T, ctx context.Context, ctrName string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, "docker", "logs", ctrName)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker logs %s: %v (stderr=%q)", ctrName, err, stderr.String())
	}
	if stdout.Len() > 0 {
		t.Fatalf("expected empty stdout from gateway container, got %q", stdout.String())
	}
	return stderr.String()
}

func runDocker(t *testing.T, ctx context.Context, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s failed: %v\n%s", strings.Join(args, " "), err, string(out))
	}
	return string(out)
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isPeerClosedErr(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
}

func isPeerWriteClosedErr(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}

func randomHexSuffix(t *testing.T) string {
	t.Helper()
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}
