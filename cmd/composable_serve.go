package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/spf13/cobra"

	"github.com/shell-echo/sandbox/blocks"
	"github.com/shell-echo/sandbox/capabilities"
	"github.com/shell-echo/sandbox/config"
	k8sdriver "github.com/shell-echo/sandbox/driver/kubernetes"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/internal/composable"
	"github.com/shell-echo/sandbox/internal/composable/k8sruntime"
	"github.com/shell-echo/sandbox/internal/composable/pgstore"
	"github.com/shell-echo/sandbox/internal/composable/valkeynotify"
	"github.com/shell-echo/sandbox/internal/multitenant"
	"github.com/shell-echo/sandbox/internal/secretfile"
	"github.com/shell-echo/sandbox/internal/telemetry"
	"github.com/shell-echo/sandbox/server"
	"github.com/shell-echo/sandbox/server/api/gonic"
	"github.com/shell-echo/sandbox/server/api/middleware"
	"github.com/shell-echo/sandbox/server/api/router"
)

const (
	maxComposableHADSNBytes = 4 << 10
	maxComposableHATLSBytes = 1 << 20
)

var composableCmd = &cobra.Command{
	Use:   "composable",
	Short: "Operate the dedicated production HA Composable control plane (ADR 0066)",
}

var composableServeCmd = &cobra.Command{
	Use:          "serve",
	Short:        "Start the multi-replica production HA Composable control plane (Kubernetes + PostgreSQL)",
	SilenceUsage: true,
	RunE:         runComposableServe,
}

func init() {
	composableCmd.AddCommand(composableServeCmd)
	rootCmd.AddCommand(composableCmd)
}

func validateComposableServeStartup(
	haCfg *config.ComposableHAConfig,
	runtimeCfg *config.RuntimeConfig,
) error {
	if haCfg == nil || !haCfg.Enabled {
		return errors.New("composable serve requires composable_ha.enabled=true")
	}
	if err := haCfg.Validate(); err != nil {
		return fmt.Errorf("validate composable_ha configuration: %w", err)
	}
	if runtimeCfg == nil || runtimeCfg.Driver != config.RuntimeKubernetesDriver {
		return errors.New("composable serve requires runtime.driver=\"kubernetes\"")
	}
	if !runtimeCfg.Kubernetes.VerifyRuntimeClasses {
		return errors.New("composable serve requires runtime.kubernetes.verify_runtime_classes=true")
	}
	return nil
}

func runComposableServe(cmd *cobra.Command, _ []string) (result error) {
	ctx := cmd.Context()
	haCfg := config.ComposableHA
	runtimeCfg := config.Runtime
	if err := validateComposableServeStartup(haCfg, runtimeCfg); err != nil {
		return err
	}

	// 1. Load API Bearer authentication credentials (mode-0600 JSON).
	localAuth, err := middleware.LoadLocalAuthenticator(haCfg.API.AuthCredentialsFile)
	if err != nil {
		return fmt.Errorf("load composable_ha api auth credentials: %w", err)
	}

	// 2. Load optional API TLS configuration (mandatory on non-loopback).
	var apiTLS *tls.Config
	if haCfg.API.TLSCertFile != "" || haCfg.API.TLSKeyFile != "" {
		apiTLS, err = loadComposableHAServerTLSConfig(haCfg.API.TLSCertFile, haCfg.API.TLSKeyFile)
		if err != nil {
			return err
		}
	}

	// 3. Load mandatory supervisor mTLS client configuration.
	supTLS, err := loadComposableHASupervisorClientTLSConfig(haCfg.SupervisorTLS)
	if err != nil {
		return err
	}

	// 4. Open PostgreSQL single coordination authority via mode-0600 dsn_file.
	rawDSN, err := secretfile.Read(haCfg.Postgres.DSNFile, maxComposableHADSNBytes)
	if err != nil {
		return errors.New("load composable_ha postgres.dsn_file failed: must be mode-0600 regular file")
	}
	dsn := strings.TrimSpace(string(rawDSN))
	clear(rawDSN)
	if dsn == "" {
		return errors.New("composable_ha postgres.dsn_file is empty")
	}
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("parse composable_ha postgres DSN failed")
	}
	poolCfg.MaxConns = int32(haCfg.Postgres.MaxConnections)
	poolCfg.MinConns = int32(haCfg.Postgres.MinConnections)

	startupCtx, cancelStartup := context.WithTimeout(ctx, time.Duration(haCfg.Postgres.StartupTimeoutSeconds)*time.Second)
	defer cancelStartup()
	pool, err := pgxpool.NewWithConfig(startupCtx, poolCfg)
	if err != nil {
		return errors.New("connect composable_ha postgres pool failed")
	}
	defer pool.Close()
	if err := pool.Ping(startupCtx); err != nil {
		return errors.New("ping composable_ha postgres pool failed")
	}

	pgStore, err := pgstore.New(pool, pgstore.Config{
		ReplicaID: haCfg.ReplicaID,
	})
	if err != nil {
		return fmt.Errorf("initialize composable_ha pgstore: %w", err)
	}
	defer func() { result = errors.Join(result, pgStore.Close()) }()

	// 5. Construct Kubernetes Driver + SecretClient + verified RuntimeClasses.
	k8sCfg := runtimeCfg.Kubernetes
	k8sDrv, restClient, _, err := NewKubernetesDriverAndClientFromConfig(ctx, k8sCfg)
	if err != nil {
		return fmt.Errorf("initialize composable_ha kubernetes driver: %w", err)
	}
	secretMgr, err := NewK8sSecretManagerFromConfig(restClient, k8sCfg, haCfg.SupervisorTLS)
	if err != nil {
		return fmt.Errorf("initialize composable_ha k8s secret manager: %w", err)
	}
	supHTTPClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     supTLS,
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     60 * time.Second,
		},
	}
	execBridge, err := k8sdriver.NewProductionRuntimePodExecutor(k8sdriver.RuntimePodExecutorConfig{
		Driver:                k8sDrv,
		Keys:                  secretMgr,
		Scheme:                "https",
		RequireTLS:            true,
		RequireIdentityAnchor: true,
		HTTPClient:            supHTTPClient,
	})
	if err != nil {
		return fmt.Errorf("initialize composable_ha production RuntimePodExecutor: %w", err)
	}
	defaultIso, err := multitenant.ParseIsolationProfile(k8sCfg.DefaultIsolationProfile)
	if err != nil {
		return fmt.Errorf("parse default isolation profile: %w", err)
	}
	k8sRT, err := k8sruntime.New(k8sruntime.Config{
		Driver:                  k8sDrv,
		Executor:                execBridge,
		Secrets:                 secretMgr,
		DefaultIsolationProfile: defaultIso,
		DefaultNetworkPolicyRef: haCfg.DefaultNetworkPolicyRef,
		RuntimeBinaryPath:       haCfg.RuntimeBinaryPath,
		BrowserSeccompLocalhost: haCfg.BrowserSeccompProfile,
	})
	if err != nil {
		return fmt.Errorf("initialize composable_ha k8sruntime: %w", err)
	}

	// 6. Compile Capability Registry from declarative config / blocks / plugins.
	reg, err := compileComposableHARegistry(ctx, haCfg, config.CloneCapabilities())
	if err != nil {
		return fmt.Errorf("compile composable_ha capability registry: %w", err)
	}

	// 7. Optional soft-state Valkey/Redis Pub/Sub revocation fan-out.
	var (
		valkeyClient   goredis.UniversalClient
		valkeyNotifier *valkeynotify.Notifier
	)
	if haCfg.Valkey.Enabled {
		vc, vcErr := buildComposableHAValkeyClient(ctx, haCfg.Valkey)
		if vcErr != nil {
			return vcErr
		}
		valkeyClient = vc
		defer func() { result = errors.Join(result, valkeyClient.Close()) }()
		valkeyNotifier = valkeynotify.New(valkeyClient, valkeynotify.Config{
			ReplicaID: haCfg.ReplicaID,
			Channel:   haCfg.Valkey.Channel,
		})
	}

	// 8. Wire low-cardinality Prometheus runtime metrics & HA Manager.
	runtimeMetrics := telemetry.NewRuntimeMetricsRecorder()
	runtimeMetrics.SetRuntimeInfo("kubernetes", string(defaultIso))
	runtimeMetrics.SetRuntimeHealthy("kubernetes", true)
	seedCapabilitiesLoadedMetrics(runtimeMetrics, reg)

	haRT, err := NewProductionHAComposableRuntime(ctx, ProductionHAComposableConfig{
		Registry:         reg,
		PGStore:          pgStore,
		K8sRuntime:       k8sRT,
		ValkeyNotifier:   valkeyNotifier,
		IsolationProfile: defaultIso,
		RuntimeMetrics:   runtimeMetrics,
	})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, haRT.Close()) }()

	// 9. Serve ONLY /health, /composable/*, and /metrics (zero /instances, zero Fleet).
	debug := config.Application != nil && config.Application.IsDevelopment()
	apiSrv, err := newComposableHAHTTPServer(
		debug,
		haCfg.API,
		apiTLS,
		localAuth,
		&router.ComposableDeps{Manager: haRT.Manager},
		runtimeMetrics,
	)
	if err != nil {
		return err
	}

	stopReload := startLocalAuthReloadWatcher(localAuth, nil, nil)
	defer stopReload()

	return server.RunE(map[string]server.Server{"composable-ha": apiSrv})
}

func compileComposableHARegistry(ctx context.Context, haCfg *config.ComposableHAConfig, caps map[string]config.CapabilityConfig) (*composable.Registry, error) {
	var blockReg *blocks.Registry
	if haCfg.BlocksDir != "" {
		loaded, err := blocks.LoadDir(ctx, haCfg.BlocksDir)
		if err != nil {
			return nil, fmt.Errorf("load composable_ha blocks_dir: %w", err)
		}
		blockReg = loaded
	}
	var pluginCat *capabilities.Catalog
	if haCfg.PluginsDir != "" {
		loaded, err := capabilities.LoadDir(ctx, haCfg.PluginsDir)
		if err != nil {
			return nil, fmt.Errorf("load composable_ha plugins_dir: %w", err)
		}
		pluginCat = loaded
	}
	return composable.Compile(composable.CompileInput{
		Overrides:      caps,
		Blocks:         blockReg,
		Plugins:        pluginCat,
		EnabledPlugins: haCfg.EnabledPlugins,
	})
}

func readBoundedComposableHAPEM(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("PEM path must be a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxComposableHATLSBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxComposableHATLSBytes || len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("PEM file empty or exceeds 1 MiB")
	}
	return raw, nil
}

func loadComposableHAServerTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	certPEM, err := readBoundedComposableHAPEM(certFile)
	if err != nil {
		return nil, errors.New("load composable_ha api TLS certificate failed")
	}
	keyPEM, err := secretfile.Read(keyFile, maxComposableHATLSBytes)
	if err != nil {
		return nil, errors.New("load composable_ha api TLS private key failed: must be mode-0600 regular file")
	}
	defer clear(keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, errors.New("load composable_ha api TLS certificate/key pair failed")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}, nil
}

func loadComposableHASupervisorClientTLSConfig(cfg config.ComposableHASupervisorTLSConf) (*tls.Config, error) {
	caPEM, err := readBoundedComposableHAPEM(cfg.CAFile)
	if err != nil {
		return nil, errors.New("load composable_ha supervisor_tls.ca_file failed")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("composable_ha supervisor_tls.ca_file contains no valid PEM certificates")
	}
	certPEM, err := readBoundedComposableHAPEM(cfg.ClientCertFile)
	if err != nil {
		return nil, errors.New("load composable_ha supervisor_tls.client_cert_file failed")
	}
	keyPEM, err := secretfile.Read(cfg.ClientKeyFile, maxComposableHATLSBytes)
	if err != nil {
		return nil, errors.New("load composable_ha supervisor_tls.client_key_file failed: must be mode-0600 regular file")
	}
	defer clear(keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, errors.New("load composable_ha supervisor_tls client cert/key pair failed")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		ServerName:   strings.TrimSpace(cfg.ServerName),
	}, nil
}

func buildComposableHAValkeyClient(ctx context.Context, cfg config.ComposableHAValkeyConfig) (goredis.UniversalClient, error) {
	opts := &goredis.Options{
		Addr:     cfg.Address,
		Username: cfg.Username,
		DB:       cfg.DB,
	}
	if cfg.PasswordFile != "" {
		rawPass, err := secretfile.Read(cfg.PasswordFile, maxComposableHADSNBytes)
		if err != nil {
			return nil, errors.New("load composable_ha valkey.password_file failed: must be mode-0600 regular file")
		}
		opts.Password = strings.TrimSpace(string(rawPass))
		clear(rawPass)
	}
	if cfg.EffectiveTLSRequired() {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.CAFile != "" {
			caPEM, err := readBoundedComposableHAPEM(cfg.CAFile)
			if err != nil {
				return nil, errors.New("load composable_ha valkey.ca_file failed")
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, errors.New("composable_ha valkey.ca_file contains no valid PEM certificates")
			}
			tlsCfg.RootCAs = pool
		}
		if cfg.ClientCertFile != "" {
			certPEM, err := readBoundedComposableHAPEM(cfg.ClientCertFile)
			if err != nil {
				return nil, errors.New("load composable_ha valkey.client_cert_file failed")
			}
			keyPEM, err := secretfile.Read(cfg.ClientKeyFile, maxComposableHATLSBytes)
			if err != nil {
				return nil, errors.New("load composable_ha valkey.client_key_file failed: must be mode-0600 regular file")
			}
			defer clear(keyPEM)
			cert, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				return nil, errors.New("load composable_ha valkey client cert/key pair failed")
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		opts.TLSConfig = tlsCfg
	}
	cli := goredis.NewClient(opts)
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := cli.Ping(pingCtx).Err(); err != nil {
		_ = cli.Close()
		return nil, errors.New("connect composable_ha valkey failed")
	}
	return cli, nil
}

type composableHAHTTPServer struct {
	addr    string
	tlsCfg  *tls.Config
	handler http.Handler
	mu      sync.Mutex
	httpSrv *http.Server
}

var _ server.Server = (*composableHAHTTPServer)(nil)

func newComposableHAHTTPServer(
	debug bool,
	apiCfg config.ComposableHAAPIConfig,
	tlsCfg *tls.Config,
	localAuth *middleware.LocalAuthenticator,
	deps *router.ComposableDeps,
	extraMetrics ...telemetry.PrometheusWriter,
) (*composableHAHTTPServer, error) {
	if localAuth == nil {
		return nil, errors.New("composable HA HTTP server requires LocalAuthenticator")
	}
	if deps == nil || deps.Manager == nil {
		return nil, errors.New("composable HA HTTP server requires ComposableDeps.Manager")
	}
	if debug {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}
	engine := gonic.New()
	engine.HandleMethodNotAllowed = true
	engine.Use(middleware.Recovery(debug))
	engine.Use(middleware.RequestID())
	engine.Use(middleware.BodyLimitWithOverrides(
		64<<10,
		middleware.RouteBodyLimit{Method: http.MethodPut, FullPath: "/composable/workspaces/:id/files", MaxBytes: instance.MaxFileTransferBytes},
		middleware.RouteBodyLimit{Method: http.MethodPut, FullPath: "/composable/workspaces/:id/files/archive", MaxBytes: instance.MaxFileTransferBytes},
	))
	engine.Use(middleware.AccessLog())
	engine.Use(middleware.RequireLocalAuth(localAuth))
	engine.Use(middleware.Response(debug))
	if err := engine.SetTrustedProxies(nil); err != nil {
		return nil, fmt.Errorf("set trusted proxies: %w", err)
	}

	metricsRegistry, err := telemetry.New([]telemetry.Metric{
		{Name: "sandbox_api_requests_total"},
		{Name: "sandbox_api_errors_total"},
	})
	if err != nil {
		return nil, fmt.Errorf("init telemetry registry: %w", err)
	}
	router.InitComposableOnly(engine, deps)

	writers := make([]telemetry.PrometheusWriter, 0, 1+len(extraMetrics))
	writers = append(writers, metricsRegistry)
	writers = append(writers, extraMetrics...)
	metricsHandler := telemetry.MultiMetricsHandler(writers...)
	engine.GET("/metrics", middleware.RequireScope(middleware.ScopeInstancesAdmin), func(c *gonic.Context) {
		metricsHandler.ServeHTTP(c.Writer, c.Request)
	})

	handler := telemetry.HTTPMiddleware(
		metricsRegistry,
		"sandbox_api_requests_total",
		"sandbox_api_errors_total",
	)(engine.Handler())

	return &composableHAHTTPServer{
		addr:    net.JoinHostPort(apiCfg.Host, strconv.Itoa(apiCfg.Port)),
		tlsCfg:  tlsCfg,
		handler: handler,
	}, nil
}

func (s *composableHAHTTPServer) Startup(ctx context.Context) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.addr)
	if err != nil {
		return fmt.Errorf("bind composable HA API server on %s: %w", s.addr, err)
	}
	if s.tlsCfg != nil {
		ln = tls.NewListener(ln, s.tlsCfg)
	}
	httpSrv := &http.Server{
		Addr:              s.addr,
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		WriteTimeout:      0,
	}
	s.mu.Lock()
	s.httpSrv = httpSrv
	s.mu.Unlock()

	stopClosing := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopClosing()

	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !(ctx.Err() != nil && errors.Is(err, net.ErrClosed)) {
		return fmt.Errorf("start composable HA API server: %w", err)
	}
	return nil
}

func (s *composableHAHTTPServer) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.httpSrv
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func seedCapabilitiesLoadedMetrics(rec *telemetry.RuntimeMetricsRecorder, reg *composable.Registry) {
	if rec == nil || reg == nil {
		return
	}
	counts := map[string]map[bool]int64{
		"builtin": {true: 0, false: 0},
		"plugin":  {true: 0, false: 0},
		"block":   {true: 0, false: 0},
		"config":  {true: 0, false: 0},
	}
	for _, spec := range reg.ListAll() {
		src := string(spec.Source)
		if src == "" {
			src = "builtin"
		}
		if _, ok := counts[src]; !ok {
			src = "config"
		}
		counts[src][spec.Enabled]++
	}
	for src, byEn := range counts {
		for en, n := range byEn {
			rec.SetCapabilitiesLoaded(src, en, n)
		}
	}
}
