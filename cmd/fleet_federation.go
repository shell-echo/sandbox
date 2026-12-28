//go:build !nofleet

package cmd

import (
	"context"
	"fmt"
	"time"

	"github.com/shell-echo/sandbox/config"
	"github.com/shell-echo/sandbox/internal/fleet"
	"github.com/shell-echo/sandbox/internal/fleet/federation"
	"github.com/shell-echo/sandbox/internal/fleet/federation/httptransport"
	"github.com/shell-echo/sandbox/server/fleet/redissession"
)

func buildFederationPeers(cfg config.FleetConfig) ([]federation.PeerClient, []fleet.InventorySource, bool, error) {
	if len(cfg.EnterpriseSource.Peers) == 0 {
		return nil, nil, false, nil
	}
	peers := make([]federation.PeerClient, 0, len(cfg.EnterpriseSource.Peers))
	sources := make([]fleet.InventorySource, 0, len(cfg.EnterpriseSource.Peers))
	anyCap := false
	for _, pc := range cfg.EnterpriseSource.Peers {
		cli, err := httptransport.NewHTTPPeerClient(httptransport.ClientOptions{
			PeerID:             pc.ID,
			ClusterAlias:       pc.ClusterAlias,
			Endpoint:           pc.Endpoint,
			CAFile:             pc.CAFile,
			ClientCertFile:     pc.ClientCertFile,
			ClientKeyFile:      pc.ClientKeyFile,
			BearerTokenFile:    pc.BearerTokenFile,
			EnableOps:          pc.EnableOps,
			EnableFramePreview: pc.EnableFramePreview,
			EnableLive:         pc.EnableLive,
			EnablePlayback:     pc.EnablePlayback,
		})
		if err != nil {
			return nil, nil, false, fmt.Errorf("initialize federation peer %q: %w", pc.ID, err)
		}
		src, err := federation.NewPeerInventorySource(cli)
		if err != nil {
			return nil, nil, false, fmt.Errorf("initialize federation inventory source %q: %w", pc.ID, err)
		}
		peers = append(peers, cli)
		sources = append(sources, src)
		if pc.EnableOps || pc.EnableFramePreview || pc.EnableLive || pc.EnablePlayback {
			anyCap = true
		}
	}
	return peers, sources, anyCap, nil
}

func buildRedisSessionStore(ctx context.Context, cfg config.FleetConfig, onError func(string)) (*redissession.Store, error) {
	sc := cfg.SessionStore
	store, err := redissession.New(redissession.Options{
		Address:        sc.RedisAddress,
		Username:       sc.RedisUsername,
		PasswordFile:   sc.RedisPasswordFile,
		DB:             sc.RedisDB,
		KeyPrefix:      sc.RedisKeyPrefix,
		TLSRequired:    sc.RedisTLSRequired,
		CAFile:         sc.RedisCAFile,
		ClientCertFile: sc.RedisClientCertFile,
		ClientKeyFile:  sc.RedisClientKeyFile,
		MaxSessions:    cfg.MaxSessions,
		IdleTTL:        time.Duration(cfg.IdleTTLSeconds) * time.Second,
		SessionTTL:     time.Duration(cfg.SessionTTLSeconds) * time.Second,
		OnError:        onError,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize enterprise fleet redis session store: %w", err)
	}
	if err := store.Ping(ctx); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("connect enterprise fleet redis session store: %w", err)
	}
	return store, nil
}
