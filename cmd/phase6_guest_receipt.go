package cmd

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/guestagent"
	"github.com/shell-echo/sandbox-runtime/internal/guestreceipt"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"github.com/shell-echo/sandbox-runtime/roleprocess"
	"github.com/shell-echo/sandbox-runtime/server"
)

func newLocalGuestReceipt(deployment string, profile securityprofile.Profile, origin string) (*guestreceipt.Recorder, error) {
	configDigest, ok := config.Phase6CoreStartupDigest(deployment)
	if !ok || securityprofile.VerifySlice6GuestReceiptLocalProfile(profile, origin) != nil {
		return nil, errors.New("private Guest receipt local candidate is unavailable")
	}
	role := ""
	switch deployment {
	case "product-runtime":
		role = "product"
	case "guest-runtime":
		role = "guest"
	default:
		return nil, errors.New("private Guest receipt role is unavailable")
	}
	return guestreceipt.NewV2(os.Stdout, role, profile.ProfileDigest, configDigest)
}

type guestReceiptFinalizer interface {
	Seal(context.Context) error
	Abort()
}

func sealLocalGuestReceipt(ctx context.Context, recorder guestReceiptFinalizer) error {
	if recorder == nil {
		return guestreceipt.ErrUnavailable
	}
	if ctx == nil || ctx.Err() != nil {
		recorder.Abort()
		return guestreceipt.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return recorder.Seal(ctx)
}

type productGuestReceiptServer struct {
	server.Server
	hub        *guestagent.Hub
	recorder   guestReceiptFinalizer
	retirement bool
}

func (s productGuestReceiptServer) Shutdown(ctx context.Context) error {
	// The underlying server drains hijacked transports. Join every Hub handler
	// even when that drain reports an error, then stop the retirement worker.
	// This business cleanup is independent of the optional private receipt.
	transportErr := s.Server.Shutdown(ctx)
	handlerErr := s.hub.QuiesceObservation(ctx)
	var retirementErr error
	if s.retirement {
		retirementErr = s.hub.ShutdownRetirement(ctx)
	}
	if err := errors.Join(transportErr, handlerErr, retirementErr); err != nil {
		if s.recorder != nil {
			s.recorder.Abort()
		}
		return err
	}
	if s.recorder == nil {
		return nil
	}
	return sealLocalGuestReceipt(ctx, s.recorder)
}

// Guest's sole observation producer is Agent.Run. The opt-in graph wrapper
// waits for that actual lifecycle before sealing under RunE's existing
// shutdown context; ordinary Guest graphs retain their original semantics.
func bindGuestReceiptGraph(graph *roleprocess.ApplicationGraph, recorder guestReceiptFinalizer) error {
	if graph == nil || graph.Start == nil || graph.Shutdown == nil || recorder == nil {
		return guestreceipt.ErrUnavailable
	}
	start, shutdown := graph.Start, graph.Shutdown
	done := make(chan struct{})
	graph.Start = func(ctx context.Context) error {
		defer close(done)
		return start(ctx)
	}
	graph.Shutdown = func(ctx context.Context) error {
		err := shutdown(ctx)
		if err != nil {
			recorder.Abort()
			return err
		}
		if ctx == nil {
			recorder.Abort()
			return guestreceipt.ErrUnavailable
		}
		select {
		case <-done:
		case <-ctx.Done():
			recorder.Abort()
			return guestreceipt.ErrUnavailable
		}
		return sealLocalGuestReceipt(ctx, recorder)
	}
	return nil
}

func productGuestReceiptOrigin(profile securityprofile.Profile) string {
	for _, edge := range profile.TrustEdges {
		if edge.ID == "guest-product" {
			return "wss://" + edge.TargetAddress + edge.RoutePath
		}
	}
	return ""
}
