package docker

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

type engine interface {
	ping(context.Context) error
	ensureImage(context.Context, string, PullPolicy) error
	create(context.Context, createRequest) (string, error)
	inspect(context.Context, string) (containerInfo, error)
	listManaged(context.Context, string, string) ([]managedContainer, error)
	start(context.Context, string) error
	stop(context.Context, string, int) error
	remove(context.Context, string) error
	close() error
}

type createRequest struct {
	name                  string
	runtime               string
	image                 string
	entrypoint            []string
	command               []string
	env                   []string
	workingDir            string
	labels                map[string]string
	memoryBytes           int64
	nanoCPUs              int64
	pidsLimit             int64
	stopTimeout           int
	init                  *bool
	user                  string
	readonly              bool
	tmpfs                 map[string]string
	workspaceVolume       string
	workspaceMount        *instance.WorkspaceMountPlan
	extraMounts           []mount.Mount
	restrictedNetworkName string
	restrictedNetworkDNS  string
	restrictedNetworkIP   string
	seccompProfile        string
	storageOpt            map[string]string
}

type containerMount struct {
	kind        instance.WorkspaceMountKind
	source      string
	destination string
	rw          bool
}

type containerInfo struct {
	id          string
	labels      map[string]string
	mounts      []containerMount
	status      string
	running     bool
	paused      bool
	restarting  bool
	dead        bool
	pid         int
	exitCode    int
	oomKilled   bool
	error       string
	startedAt   time.Time
	networkMode string
	tmpfs       map[string]string
	memoryLimit int64
	pidsLimit   int64
}

type managedContainer struct {
	id        string
	labels    map[string]string
	createdAt time.Time
	running   bool
}

type volPrepLockEntry struct {
	sem  chan struct{}
	refs int
}

type mobyEngine struct {
	client         *client.Client
	pullToken      chan struct{}
	volPrepLocksMu sync.Mutex
	volPrepLocks   map[string]*volPrepLockEntry
}

func newMobyEngine(host string) (*mobyEngine, error) {
	effectiveHost := strings.TrimSpace(host)
	if effectiveHost == "" {
		// In dev mode (when callers omit an explicit host), resolve active
		// Docker context or well-known local daemon sockets before falling
		// back to /var/run/docker.sock. Production callers pass a resolved
		// host via Driver.New(..., WithProductionMode(true)).
		effectiveHost, _ = ResolveEffectiveDockerHost("", false)
	}
	options := []client.Opt{client.FromEnv}
	if effectiveHost != "" {
		// Keep Docker TLS environment settings while allowing the project
		// configuration or resolved socket to override only the endpoint.
		options = append(options, client.WithHost(effectiveHost))
	}
	apiClient, err := client.New(options...)
	if err != nil {
		return nil, err
	}
	pullToken := make(chan struct{}, 1)
	pullToken <- struct{}{}
	return &mobyEngine{client: apiClient, pullToken: pullToken}, nil
}

func (e *mobyEngine) ping(ctx context.Context) error {
	result, err := e.client.Ping(ctx, client.PingOptions{NegotiateAPIVersion: true})
	if err != nil {
		return err
	}
	if result.OSType != "" && result.OSType != "linux" {
		return fmt.Errorf("unsupported Docker engine OS %q", result.OSType)
	}
	return nil
}

func (e *mobyEngine) ensureImage(ctx context.Context, image string, policy PullPolicy) error {
	if policy == PullNever {
		return nil
	}
	if policy == PullIfNotPresent {
		// Fast path (ADR 0066): inspect locally cached images without holding
		// the global pull semaphore so concurrent slots do not serialize on
		// already-present images.
		if _, err := e.client.ImageInspect(ctx, image); err == nil {
			return nil
		} else if !cerrdefs.IsNotFound(err) {
			return err
		}
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-e.pullToken:
	}
	defer func() { e.pullToken <- struct{}{} }()

	if policy == PullIfNotPresent {
		// Re-check under the pull token so concurrent misses for the same
		// image coalesce onto a single pull.
		if _, err := e.client.ImageInspect(ctx, image); err == nil {
			return nil
		} else if !cerrdefs.IsNotFound(err) {
			return err
		}
	}
	response, err := e.client.ImagePull(ctx, image, client.ImagePullOptions{})
	if err != nil {
		return err
	}
	defer response.Close()
	return response.Wait(ctx)
}

func (e *mobyEngine) create(ctx context.Context, request createRequest) (string, error) {
	pidsLimit := request.pidsLimit
	var mounts []mount.Mount
	if request.workspaceMount != nil {
		switch request.workspaceMount.Kind {
		case instance.WorkspaceMountBind:
			mounts = append(mounts, mount.Mount{
				Type:        mount.TypeBind,
				Source:      request.workspaceMount.Source,
				Target:      request.workspaceMount.Target,
				ReadOnly:    request.workspaceMount.ReadOnly,
				BindOptions: &mount.BindOptions{Propagation: mount.PropagationRPrivate},
			})
		case instance.WorkspaceMountVolume:
			mounts = append(mounts, mount.Mount{
				Type:          mount.TypeVolume,
				Source:        request.workspaceMount.Source,
				Target:        request.workspaceMount.Target,
				ReadOnly:      request.workspaceMount.ReadOnly,
				VolumeOptions: &mount.VolumeOptions{NoCopy: true},
			})
		default:
			return "", fmt.Errorf("unsupported workspace mount kind %q", request.workspaceMount.Kind)
		}
	} else if request.workspaceVolume != "" {
		mounts = append(mounts, mount.Mount{
			Type:          mount.TypeVolume,
			Source:        request.workspaceVolume,
			Target:        instance.WorkspaceTargetPath,
			VolumeOptions: &mount.VolumeOptions{NoCopy: true},
		})
	}
	if len(request.extraMounts) > 0 {
		mounts = append(mounts, request.extraMounts...)
	}
	netMode := container.NetworkMode("none")
	var dnsServers []netip.Addr
	var netCfg *network.NetworkingConfig
	if request.restrictedNetworkName != "" {
		dnsAddr, err := netip.ParseAddr(request.restrictedNetworkDNS)
		if err != nil || !dnsAddr.Is4() || !dnsAddr.IsPrivate() {
			return "", fmt.Errorf("invalid restricted network DNS address %q", request.restrictedNetworkDNS)
		}
		netMode = container.NetworkMode(request.restrictedNetworkName)
		dnsServers = []netip.Addr{dnsAddr}
		if request.restrictedNetworkIP != "" {
			ipAddr, err := netip.ParseAddr(request.restrictedNetworkIP)
			if err != nil || !ipAddr.Is4() || !ipAddr.IsPrivate() {
				return "", fmt.Errorf("invalid restricted network IP address %q", request.restrictedNetworkIP)
			}
			netCfg = &network.NetworkingConfig{
				EndpointsConfig: map[string]*network.EndpointSettings{
					request.restrictedNetworkName: {IPAMConfig: &network.EndpointIPAMConfig{IPv4Address: ipAddr}},
				},
			}
		}
	}
	secOpts := []string{"no-new-privileges:true"}
	if trimmed := strings.TrimSpace(request.seccompProfile); trimmed != "" {
		if strings.EqualFold(trimmed, "unconfined") {
			return "", errors.New("seccomp=unconfined is forbidden")
		}
		secOpts = append(secOpts, "seccomp="+trimmed)
	}
	result, err := e.client.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: request.name,
		Config: &container.Config{
			Image:       request.image,
			Entrypoint:  request.entrypoint,
			Cmd:         request.command,
			Env:         request.env,
			WorkingDir:  request.workingDir,
			Labels:      request.labels,
			StopTimeout: &request.stopTimeout,
			User:        request.user,
		},
		HostConfig: &container.HostConfig{
			Runtime:        request.runtime,
			NetworkMode:    netMode,
			DNS:            dnsServers,
			CapDrop:        []string{"ALL"},
			SecurityOpt:    secOpts,
			Init:           request.init,
			AutoRemove:     false,
			ReadonlyRootfs: request.readonly,
			Tmpfs:          request.tmpfs,
			StorageOpt:     request.storageOpt,
			Mounts:         mounts,
			LogConfig: container.LogConfig{
				Type:   "local",
				Config: map[string]string{"max-size": "10m", "max-file": "3"},
			},
			Resources: container.Resources{
				Memory:     request.memoryBytes,
				MemorySwap: request.memoryBytes,
				NanoCPUs:   request.nanoCPUs,
				PidsLimit:  &pidsLimit,
			},
		},
		NetworkingConfig: netCfg,
	})
	if err != nil {
		return "", err
	}
	return result.ID, nil
}

func (e *mobyEngine) inspect(ctx context.Context, id string) (containerInfo, error) {
	result, err := e.client.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return containerInfo{}, err
	}
	response := result.Container
	if response.State == nil || response.Config == nil {
		return containerInfo{}, fmt.Errorf("docker inspect returned incomplete container data")
	}
	var observedMounts []containerMount
	for _, m := range response.Mounts {
		var kind instance.WorkspaceMountKind
		switch m.Type {
		case mount.TypeBind:
			kind = instance.WorkspaceMountBind
		case mount.TypeVolume:
			kind = instance.WorkspaceMountVolume
		default:
			// Preserve other mount types (such as tmpfs) under /mnt/user-data so
			// mount evidence inspection rejects unexpected nested mounts (P1-R4).
			if m.Destination != instance.WorkspaceTargetPath && !strings.HasPrefix(m.Destination, instance.WorkspaceTargetPath+"/") {
				continue
			}
			kind = instance.WorkspaceMountKind(string(m.Type))
		}
		source := m.Source
		if m.Type == mount.TypeVolume && m.Name != "" {
			source = m.Name
		}
		observedMounts = append(observedMounts, containerMount{
			kind:        kind,
			source:      source,
			destination: m.Destination,
			rw:          m.RW,
		})
	}
	var startedAt time.Time
	if response.State.StartedAt != "" {
		if parsed, parseErr := time.Parse(time.RFC3339Nano, response.State.StartedAt); parseErr == nil {
			startedAt = parsed.UTC()
		}
	}
	var (
		networkMode string
		tmpfsMap    map[string]string
		memoryLimit int64
		pidsLimit   int64
	)
	if response.HostConfig != nil {
		networkMode = string(response.HostConfig.NetworkMode)
		memoryLimit = response.HostConfig.Memory
		if response.HostConfig.PidsLimit != nil {
			pidsLimit = *response.HostConfig.PidsLimit
		}
		if len(response.HostConfig.Tmpfs) > 0 {
			tmpfsMap = make(map[string]string, len(response.HostConfig.Tmpfs))
			for k, v := range response.HostConfig.Tmpfs {
				tmpfsMap[k] = v
			}
		}
	}
	return containerInfo{
		id:          response.ID,
		labels:      response.Config.Labels,
		mounts:      observedMounts,
		status:      string(response.State.Status),
		running:     response.State.Running,
		paused:      response.State.Paused,
		restarting:  response.State.Restarting,
		dead:        response.State.Dead,
		pid:         response.State.Pid,
		exitCode:    response.State.ExitCode,
		oomKilled:   response.State.OOMKilled,
		error:       response.State.Error,
		startedAt:   startedAt,
		networkMode: networkMode,
		tmpfs:       tmpfsMap,
		memoryLimit: memoryLimit,
		pidsLimit:   pidsLimit,
	}, nil
}

func (e *mobyEngine) listManaged(ctx context.Context, namespace, controllerID string) ([]managedContainer, error) {
	filters := make(client.Filters).
		Add("label", managedLabel+"=true").
		Add("label", namespaceLabel+"="+namespace).
		Add("label", controllerLabel+"="+controllerID)
	result, err := e.client.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filters})
	if err != nil {
		return nil, err
	}
	containers := make([]managedContainer, 0, len(result.Items))
	for _, item := range result.Items {
		containers = append(containers, managedContainer{
			id:        item.ID,
			labels:    item.Labels,
			createdAt: time.Unix(item.Created, 0).UTC(),
			running:   strings.EqualFold(string(item.State), "running"),
		})
	}
	return containers, nil
}

func (e *mobyEngine) start(ctx context.Context, id string) error {
	_, err := e.client.ContainerStart(ctx, id, client.ContainerStartOptions{})
	return err
}

func (e *mobyEngine) stop(ctx context.Context, id string, timeout int) error {
	_, err := e.client.ContainerStop(ctx, id, client.ContainerStopOptions{Timeout: &timeout})
	return err
}

func (e *mobyEngine) remove(ctx context.Context, id string) error {
	_, err := e.client.ContainerRemove(ctx, id, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
	return err
}

type platformInfoEngine interface {
	info(ctx context.Context) (PlatformInfo, error)
}

// PlatformInfo exposes the non-sensitive subset of Docker Engine Info needed
// to enforce native Linux local Docker boundaries, OCI runtime verification,
// and storage-driver quota capability checks.
type PlatformInfo struct {
	OSType                  string
	OperatingSystem         string
	ServerVersion           string
	SecurityOptions         []string
	Runtimes                []string
	StorageDriver           string
	StorageOptSizeSupported bool
}

func detectStorageOptSizeSupport(driver string, status [][2]string) bool {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "btrfs", "zfs":
		return true
	case "overlay2", "overlayfs":
		backingFS := ""
		hasPQuota := false
		for _, kv := range status {
			k := strings.ToLower(strings.TrimSpace(kv[0]))
			v := strings.ToLower(strings.TrimSpace(kv[1]))
			if k == "backing filesystem" {
				backingFS = v
			}
			if strings.Contains(k, "quota") || strings.Contains(v, "pquota") || strings.Contains(v, "prjquota") {
				hasPQuota = true
			}
		}
		return backingFS == "xfs" && hasPQuota
	default:
		return false
	}
}

func (e *mobyEngine) info(ctx context.Context) (PlatformInfo, error) {
	res, err := e.client.Info(ctx, client.InfoOptions{})
	if err != nil {
		return PlatformInfo{}, err
	}
	runtimes := make([]string, 0, len(res.Info.Runtimes))
	for name := range res.Info.Runtimes {
		runtimes = append(runtimes, name)
	}
	slices.Sort(runtimes)
	return PlatformInfo{
		OSType:                  res.Info.OSType,
		OperatingSystem:         res.Info.OperatingSystem,
		ServerVersion:           res.Info.ServerVersion,
		SecurityOptions:         append([]string(nil), res.Info.SecurityOptions...),
		Runtimes:                runtimes,
		StorageDriver:           res.Info.Driver,
		StorageOptSizeSupported: detectStorageOptSizeSupport(res.Info.Driver, res.Info.DriverStatus),
	}, nil
}

func (e *mobyEngine) close() error {
	return e.client.Close()
}

var _ engine = (*mobyEngine)(nil)
