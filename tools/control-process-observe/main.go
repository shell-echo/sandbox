// control-process-observe runs inside an explicitly selected container only
// as an operator probe. Its output is private evidence, never a signed permit.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/shell-echo/sandbox-runtime/internal/dockercontrol"
	"github.com/shell-echo/sandbox-runtime/internal/fdloader"
	"github.com/shell-echo/sandbox-runtime/internal/processobs"
	"github.com/shell-echo/sandbox-runtime/internal/securityprofile"
	"io"
	"os"
	"time"
)

func run() error {
	if len(os.Args) != 3 && len(os.Args) != 6 {
		return processobs.ErrIdentity
	}
	data, e := io.ReadAll(io.LimitReader(os.Stdin, (4<<20)+1))
	if e != nil || len(data) > 4<<20 {
		return processobs.ErrIdentity
	}
	defer clear(data)
	r, e := securityprofile.ReviewControlBootstrap(data)
	if e != nil {
		return processobs.ErrIdentity
	}
	var selected *securityprofile.ControlServiceIdentityV1
	for i := range r.Services {
		if r.Services[i].Principal.Name == os.Args[1] {
			selected = &r.Services[i]
		}
	}
	if selected == nil || (securityprofile.ControlObservesSource(selected.Launch.Target)) != (len(os.Args) == 6) {
		return processobs.ErrIdentity
	}
	budget := 5 * time.Second
	if securityprofile.ControlObservesSource(selected.Launch.Target) {
		budget = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	o, e := processobs.ObservePID1(ctx)
	if e != nil || processobs.Verify(o, *selected, os.Args[2]) != nil {
		return processobs.ErrIdentity
	}
	var probe *processobs.ProbeObservation
	if selected.Launch.Target == securityprofile.ControlDeliveryTarget || securityprofile.ControlObservesSource(selected.Launch.Target) {
		p, e := processobs.ObserveProbe(ctx, selected.Launch.ProbeDigest, true)
		if e != nil {
			return e
		}
		probe = &p
	}
	var source *processobs.SourceObservation
	if securityprofile.ControlObservesSource(selected.Launch.Target) && os.Args[2] == "role" {
		startup := fdloader.StartupBinding{Protocol: fdloader.ControlStartupProtocol(selected.Launch.Target), RunID: os.Args[3], Nonce: os.Args[4], ContainerID: os.Args[5], Target: selected.Launch.Target}
		session, err := dockercontrol.PrepareControlSource(ctx, data, startup)
		if err != nil {
			return err
		}
		defer session.Close()
		v, err := session.Observe(ctx)
		if err != nil {
			return err
		}
		source = &v
	}
	return json.NewEncoder(os.Stdout).Encode(processobs.ProbeReport{Admission: "held-not-a-permit", ProfileBytesDigest: r.ProfileBytesDigest, Deployment: selected.Principal.Name, Stage: os.Args[2], Observation: o, Probe: probe, Source: source})
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "service process identity unavailable")
		os.Exit(1)
	}
}
