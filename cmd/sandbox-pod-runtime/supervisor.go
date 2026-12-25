package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podsup "github.com/shell-echo/sandbox/podruntime/supervisor"
)

func readSecretValue(direct, filePath, envName string) (string, error) {
	if strings.TrimSpace(filePath) != "" {
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(raw)), nil
	}
	if strings.TrimSpace(direct) != "" {
		return strings.TrimSpace(direct), nil
	}
	if envName != "" {
		return strings.TrimSpace(os.Getenv(envName)), nil
	}
	return "", nil
}

func decodeEd25519Key(b64 string, wantLen int) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, err
		}
	}
	if len(raw) != wantLen {
		return nil, fmt.Errorf("unexpected key length %d, want %d", len(raw), wantLen)
	}
	return raw, nil
}

func runSupervisor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("supervisor", flag.ContinueOnError)
	var (
		listenAddr       = fs.String("listen", "127.0.0.1:8080", "HTTP listen address")
		probeListenAddr  = fs.String("probe-listen", "", "optional dedicated HTTP listen address serving only /livez and /readyz probes (recommended when mTLS is enabled on --listen)")
		bootstrapSocket  = fs.String("bootstrap-socket", "/run/sandbox/bootstrap.sock", "one-time UDS path for worker bootstrap")
		instanceID       = fs.String("instance-id", os.Getenv("SANDBOX_INSTANCE_ID"), "sandbox instance identifier")
		podUID           = fs.String("pod-uid", os.Getenv("SANDBOX_POD_UID"), "optional Kubernetes Pod UID bound to request auth")
		bootGen          = fs.String("boot-generation", os.Getenv("SANDBOX_BOOT_GENERATION"), "boot generation identifier")
		tokenFlag        = fs.String("bootstrap-token", "", "one-time UDS bootstrap token (prefer --bootstrap-token-file)")
		tokenFile        = fs.String("bootstrap-token-file", "", "file containing one-time UDS bootstrap token")
		callerPubFlag    = fs.String("caller-pubkey", "", "caller Ed25519 public key (base64)")
		callerPubFile    = fs.String("caller-pubkey-file", "", "file containing caller Ed25519 public key (base64)")
		serverPrivFlag   = fs.String("server-privkey", "", "server Ed25519 private key (base64)")
		serverPrivFile   = fs.String("server-privkey-file", "", "file containing server Ed25519 private key (base64)")
		workspaceDir     = fs.String("workspace-dir", "/workspace", "workspace root directory")
		storeDir         = fs.String("store-dir", "", "optional generational workspace store directory")
		stagingDir       = fs.String("staging-dir", "/var/lib/sandbox-supervisor/staging", "private staging directory for resumable chunked imports")
		stateDir         = fs.String("state-dir", "/var/lib/sandbox-supervisor/state", "supervisor-private directory for authoritative execution receipts and tombstones")
		extensionsDir    = fs.String("extensions-dir", "", "optional directory for dynamic read-only user extension bundles")
		initialReady     = fs.Bool("initial-ready", false, "mark /readyz immediately after worker attaches")
		bootstrapTimeout = fs.Duration("bootstrap-timeout", 30*time.Second, "deadline waiting for worker bootstrap handshake")
		tlsCertFile      = fs.String("tls-cert-file", os.Getenv("SANDBOX_SUPERVISOR_TLS_CERT_FILE"), "optional TLS server certificate PEM file for HTTPS supervisor transport")
		tlsKeyFile       = fs.String("tls-key-file", os.Getenv("SANDBOX_SUPERVISOR_TLS_KEY_FILE"), "optional TLS server private key PEM file for HTTPS supervisor transport")
		tlsClientCAFile  = fs.String("tls-client-ca-file", os.Getenv("SANDBOX_SUPERVISOR_TLS_CLIENT_CA_FILE"), "optional client CA PEM file to require mTLS on supervisor transport")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	token, err := readSecretValue(*tokenFlag, *tokenFile, "SANDBOX_BOOTSTRAP_TOKEN")
	if err != nil || token == "" {
		return fmt.Errorf("bootstrap token is required: %v", err)
	}
	callerPubB64, err := readSecretValue(*callerPubFlag, *callerPubFile, "SANDBOX_CALLER_PUBKEY")
	if err != nil || callerPubB64 == "" {
		return fmt.Errorf("caller Ed25519 public key is required: %v", err)
	}
	callerPub, err := decodeEd25519Key(callerPubB64, ed25519.PublicKeySize)
	if err != nil {
		return fmt.Errorf("invalid caller public key: %w", err)
	}
	serverPrivB64, err := readSecretValue(*serverPrivFlag, *serverPrivFile, "SANDBOX_SERVER_PRIVKEY")
	if err != nil || serverPrivB64 == "" {
		return fmt.Errorf("server Ed25519 private key is required: %v", err)
	}
	serverPriv, err := decodeEd25519Key(serverPrivB64, ed25519.PrivateKeySize)
	if err != nil {
		return fmt.Errorf("invalid server private key: %w", err)
	}

	sup, err := podsup.NewServer(podsup.Config{
		InstanceID:     *instanceID,
		PodUID:         *podUID,
		BootGeneration: *bootGen,
		CallerPubKey:   ed25519.PublicKey(callerPub),
		ServerPrivKey:  ed25519.PrivateKey(serverPriv),
		WorkspaceDir:   *workspaceDir,
		StoreDir:       *storeDir,
		StagingDir:     *stagingDir,
		StateDir:       *stateDir,
		ExtensionsDir:  *extensionsDir,
		InitialReady:   *initialReady,
	})
	if err != nil {
		return err
	}
	defer sup.Close()

	tlsCfg, err := buildSupervisorTLSConfig(*tlsCertFile, *tlsKeyFile, *tlsClientCAFile)
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           sup.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
		TLSConfig:         tlsCfg,
	}
	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", *listenAddr, err)
	}
	serveLn := ln
	if tlsCfg != nil {
		serveLn = tls.NewListener(ln, tlsCfg)
	}
	var probeSrv *http.Server
	if addr := strings.TrimSpace(*probeListenAddr); addr != "" {
		probeLn, pErr := net.Listen("tcp", addr)
		if pErr != nil {
			_ = ln.Close()
			return fmt.Errorf("listen probe %s: %w", addr, pErr)
		}
		probeSrv = &http.Server{
			Addr:              addr,
			Handler:           sup.Probes().Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
		}
		go func() {
			_ = probeSrv.Serve(probeLn)
		}()
	}
	srvErrCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(serveLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErrCh <- err
		}
		close(srvErrCh)
	}()

	bootCtx, cancelBoot := context.WithTimeout(ctx, *bootstrapTimeout)
	defer cancelBoot()
	workerConn, err := podboot.ListenOnce(bootCtx, *bootstrapSocket, *bootGen, token)
	if err != nil {
		_ = httpSrv.Close()
		if probeSrv != nil {
			_ = probeSrv.Close()
		}
		return fmt.Errorf("worker bootstrap failed: %w", err)
	}
	workerClient := sup.AttachWorker(workerConn)

	select {
	case <-ctx.Done():
	case err := <-srvErrCh:
		if probeSrv != nil {
			_ = probeSrv.Close()
		}
		if err != nil {
			return err
		}
	case <-workerClient.Done():
		sup.Probes().SetState(podboot.StateQuarantined)
		_ = httpSrv.Close()
		if probeSrv != nil {
			_ = probeSrv.Close()
		}
		return errors.New("worker bootstrap connection closed unexpectedly")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var probeErr error
	if probeSrv != nil {
		probeErr = probeSrv.Shutdown(shutdownCtx)
	}
	return errors.Join(httpSrv.Shutdown(shutdownCtx), probeErr)
}

func buildSupervisorTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	certFile = strings.TrimSpace(certFile)
	keyFile = strings.TrimSpace(keyFile)
	clientCAFile = strings.TrimSpace(clientCAFile)
	if certFile == "" && keyFile == "" && clientCAFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("both --tls-cert-file and --tls-key-file are required when enabling supervisor TLS")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load supervisor TLS keypair: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	if clientCAFile != "" {
		caPEM, err := os.ReadFile(clientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read supervisor TLS client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid supervisor TLS client CA PEM")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}
