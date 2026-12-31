//go:build !nofleet

package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/federation"
	"github.com/shell-echo/sandbox/internal/fleet/federation/httptransport"
	"github.com/shell-echo/sandbox/logger"
	"github.com/shell-echo/sandbox/server"
	"github.com/spf13/cobra"
)

// EnterpriseFleetPeerOptions configures a deployable Spoke/Peer federation
// HTTPS/mTLS server exporting local sanitized inventory and optional local
// execution controllers to one trusted central Hub (ADR 0065 M27).
type EnterpriseFleetPeerOptions struct {
	PeerID               string
	ListenAddr           string
	TLS                  config.FleetTLSConfig
	AllowedHubCNs        []string
	BearerTokenFile      string
	DelegationIssuer     string
	DelegationPubKeyFile string
	K8sConfig            config.RuntimeKubernetesConfig
	ExtraSources         []fleet.InventorySource
	Ops                  fleet.OpsController
	Frames               fleet.FramePreviewer
	Live                 fleet.LiveController
	Recordings           fleet.RecordingController
	SyncInterval         time.Duration
	StaleAfter           time.Duration
}

// EnterpriseFleetPeerAssembly groups the runnable Spoke/Peer HTTPS/mTLS server
// and its background read-only Projection.
type EnterpriseFleetPeerAssembly struct {
	Server     server.Server
	PeerServer *httptransport.PeerServer
	Projection *fleet.Projection
	closeFn    func() error
}

// Close releases background projection resources cleanly.
func (a *EnterpriseFleetPeerAssembly) Close() error {
	if a == nil || a.closeFn == nil {
		return nil
	}
	return a.closeFn()
}

type peerHTTPServer struct {
	addr    string
	tlsCfg  *tls.Config
	handler http.Handler
	onStop  func(context.Context) error // R3-04 / N05: idempotent PeerServer.Shutdown barrier
	mu      sync.Mutex
	httpSrv *http.Server
}

var _ server.Server = (*peerHTTPServer)(nil)

func (p *peerHTTPServer) Startup(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", p.addr)
	if err != nil {
		return fmt.Errorf("listen fleet peer on %s: %w", p.addr, err)
	}
	tlsLn := tls.NewListener(ln, p.tlsCfg)
	httpSrv := &http.Server{
		Handler:           p.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	p.mu.Lock()
	p.httpSrv = httpSrv
	p.mu.Unlock()

	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(tlsLn) }()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = p.Shutdown(shutCtx)
		cancel()
		return ctx.Err()
	case serveErr := <-errCh:
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if p.onStop != nil {
			_ = p.onStop(shutCtx)
		}
		cancel()
		if errors.Is(serveErr, http.ErrServerClosed) {
			return nil
		}
		return serveErr
	}
}

func (p *peerHTTPServer) Shutdown(ctx context.Context) error {
	// R3-04 / N05: PeerServer.Shutdown(ctx) is itself idempotent with a shared
	// completion barrier so every concurrent Shutdown caller waits for full
	// teardown bounded by its own ctx (never returning early from a cached once).
	var stopErr error
	if p.onStop != nil {
		stopErr = p.onStop(ctx)
	}
	p.mu.Lock()
	srv := p.httpSrv
	p.mu.Unlock()
	if srv == nil {
		return stopErr
	}
	httpErr := srv.Shutdown(ctx)
	if stopErr != nil {
		return stopErr
	}
	return httpErr
}

func validateEnterprisePeerFileSeparation(opts EnterpriseFleetPeerOptions) error {
	named := []struct {
		role string
		path string
	}{
		{"tls.cert_file", opts.TLS.CertFile},
		{"tls.key_file", opts.TLS.KeyFile},
		{"tls.client_ca_file", opts.TLS.ClientCAFile},
		{"bearer_token_file", opts.BearerTokenFile},
		{"delegation_pub_file", opts.DelegationPubKeyFile},
		{"k8s.bearer_token_file", opts.K8sConfig.BearerTokenFile},
	}
	for i := 0; i < len(named); i++ {
		if named[i].path == "" {
			continue
		}
		for j := i + 1; j < len(named); j++ {
			if named[j].path == "" {
				continue
			}
			if err := fleet.CheckDistinctCredentialsFile(named[i].path, named[j].path); err != nil {
				return fmt.Errorf("enterprise fleet peer %s and %s must be distinct files", named[i].role, named[j].role)
			}
		}
	}
	return nil
}

// NewEnterpriseFleetPeerAssembly constructs a hardened, mTLS-enforcing Spoke/Peer
// server that exposes /federation/v1/* strictly to the authorized central Hub.
func NewEnterpriseFleetPeerAssembly(ctx context.Context, opts EnterpriseFleetPeerOptions) (*EnterpriseFleetPeerAssembly, error) {
	if !fleet.IsValidClusterAlias(strings.TrimSpace(opts.PeerID)) {
		return nil, fmt.Errorf("invalid fleet peer id %q", opts.PeerID)
	}
	if strings.TrimSpace(opts.ListenAddr) == "" {
		return nil, errors.New("fleet peer listen address is required")
	}
	if err := validateEnterprisePeerFileSeparation(opts); err != nil {
		return nil, err
	}
	// Mandatory mTLS for production Hub<->Peer transport (enforces mode-0600 key via secretfile).
	tlsCfg, err := LoadFleetTLSConfig(opts.TLS, true)
	if err != nil {
		return nil, fmt.Errorf("load fleet peer mTLS config: %w", err)
	}

	sources := make([]fleet.InventorySource, 0, len(opts.ExtraSources)+1)
	if len(opts.ExtraSources) == 0 {
		k8sDrv, _, err := NewKubernetesDriverFromConfig(ctx, opts.K8sConfig)
		if err != nil {
			return nil, errors.New("initialize fleet peer kubernetes driver failed")
		}
		k8sSrc, err := NewKubernetesFleetSource(k8sDrv, opts.K8sConfig)
		if err != nil {
			return nil, errors.New("initialize fleet peer kubernetes source failed")
		}
		sources = append(sources, k8sSrc)
	} else {
		for _, src := range opts.ExtraSources {
			if src != nil {
				sources = append(sources, src)
			}
		}
	}

	redactor, err := fleet.NewRedactor(nil)
	if err != nil {
		return nil, err
	}
	syncInterval := opts.SyncInterval
	if syncInterval <= 0 {
		syncInterval = 5 * time.Second
	}
	staleAfter := opts.StaleAfter
	if staleAfter <= 0 {
		staleAfter = 15 * time.Second
	}
	proj, err := fleet.NewProjection(fleet.ProjectionConfig{
		SyncInterval: syncInterval,
		StaleAfter:   staleAfter,
		MaxInstances: 512,
		OnError: func(category string) {
			logger.Errorf("enterprise fleet peer fault category=%s", category)
		},
	}, sources, redactor, fleet.NewMetrics())
	if err != nil {
		return nil, err
	}
	proj.Start(ctx)

	var verifier *federation.DelegationVerifier
	hasControllers := opts.Ops != nil || opts.Frames != nil || opts.Live != nil || opts.Recordings != nil
	if hasControllers || strings.TrimSpace(opts.DelegationPubKeyFile) != "" {
		pubKey, err := federation.LoadEd25519PublicKeyFile(opts.DelegationPubKeyFile)
		if err != nil {
			proj.Close()
			return nil, fmt.Errorf("load fleet peer delegation public key: %w", err)
		}
		verifier, err = federation.NewDelegationVerifier(opts.DelegationIssuer, opts.PeerID, pubKey, nil)
		if err != nil {
			proj.Close()
			return nil, fmt.Errorf("initialize fleet peer delegation verifier: %w", err)
		}
	}

	peerSrv, err := httptransport.NewPeerServer(httptransport.PeerServerOptions{
		PeerID:           opts.PeerID,
		Projection:       proj,
		Ops:              opts.Ops,
		Frames:           opts.Frames,
		Live:             opts.Live,
		Recordings:       opts.Recordings,
		Verifier:         verifier,
		RequireMTLS:      true,
		AllowedClientCNs: opts.AllowedHubCNs,
		BearerTokenFile:  opts.BearerTokenFile,
	})
	if err != nil {
		proj.Close()
		return nil, err
	}

	return &EnterpriseFleetPeerAssembly{
		Server: &peerHTTPServer{
			addr:    opts.ListenAddr,
			tlsCfg:  tlsCfg,
			handler: peerSrv,
			onStop:  peerSrv.Shutdown,
		},
		PeerServer: peerSrv,
		Projection: proj,
		closeFn: func() error {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := peerSrv.Shutdown(shutCtx)
			proj.Close()
			return err
		},
	}, nil
}

var (
	fleetPeerID          string
	fleetPeerListen      string
	fleetPeerTLSCert     string
	fleetPeerTLSKey      string
	fleetPeerClientCA    string
	fleetPeerAllowedCNs  []string
	fleetPeerBearerFile  string
	fleetPeerDelegIssuer string
	fleetPeerDelegPub    string
)

var fleetPeerCmd = &cobra.Command{
	Use:          "peer",
	Short:        "Start an Enterprise Fleet Federation Spoke/Peer mTLS agent (ADR 0065)",
	SilenceUsage: true,
	RunE:         runFleetPeer,
}

func init() {
	fleetPeerCmd.Flags().StringVar(&fleetPeerID, "peer-id", "", "Unique federation peer slug matching ^[a-z0-9][a-z0-9-]{0,31}$")
	fleetPeerCmd.Flags().StringVar(&fleetPeerListen, "listen", "127.0.0.1:9443", "mTLS listen address (host:port)")
	fleetPeerCmd.Flags().StringVar(&fleetPeerTLSCert, "tls-cert", "", "Path to Peer server TLS certificate")
	fleetPeerCmd.Flags().StringVar(&fleetPeerTLSKey, "tls-key", "", "Path to Peer server TLS private key (mode 0600)")
	fleetPeerCmd.Flags().StringVar(&fleetPeerClientCA, "client-ca", "", "Path to pinned CA bundle verifying Hub mTLS client certificates")
	fleetPeerCmd.Flags().StringSliceVar(&fleetPeerAllowedCNs, "allowed-hub-cn", nil, "Optional allowed Hub mTLS client certificate CommonNames")
	fleetPeerCmd.Flags().StringVar(&fleetPeerBearerFile, "bearer-token-file", "", "Optional mode-0600 bearer token file (defense-in-depth alongside mTLS)")
	fleetPeerCmd.Flags().StringVar(&fleetPeerDelegIssuer, "delegation-issuer", "", "Expected Hub delegation issuer")
	fleetPeerCmd.Flags().StringVar(&fleetPeerDelegPub, "delegation-pub-file", "", "Path to mode-0600 Hub Ed25519 delegation public key")
	fleetCmd.AddCommand(fleetPeerCmd)
}

func runFleetPeer(cmd *cobra.Command, _ []string) (result error) {
	var k8sCfg config.RuntimeKubernetesConfig
	if config.Runtime != nil {
		k8sCfg = config.Runtime.Kubernetes
	}
	asm, err := NewEnterpriseFleetPeerAssembly(cmd.Context(), EnterpriseFleetPeerOptions{
		PeerID:     fleetPeerID,
		ListenAddr: fleetPeerListen,
		TLS: config.FleetTLSConfig{
			Enabled:      true,
			CertFile:     fleetPeerTLSCert,
			KeyFile:      fleetPeerTLSKey,
			ClientCAFile: fleetPeerClientCA,
		},
		AllowedHubCNs:        fleetPeerAllowedCNs,
		BearerTokenFile:      fleetPeerBearerFile,
		DelegationIssuer:     fleetPeerDelegIssuer,
		DelegationPubKeyFile: fleetPeerDelegPub,
		K8sConfig:            k8sCfg,
	})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, asm.Close()) }()
	return server.RunE(map[string]server.Server{"fleet-peer": asm.Server})
}
