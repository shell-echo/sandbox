package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/shell-echo/sandbox/instance"
)

// ResourceKindVolumePrep identifies ephemeral, never-started archive carrier
// containers used solely to align fresh Docker named volume root ownership
// with the configured non-root numeric workload UID:GID.
const (
	ResourceKindVolumePrep = "volume-prep"
	labelVolumePrepToken   = "io.github.shell-echo.sandbox.volume-prep-token"
)

type workspaceVolumePreparer interface {
	prepareWorkspaceVolumeOwnership(ctx context.Context, image, volumeName, targetPath, user, namespace, controllerID string) error
}

// volumePrepAPI is the minimal Docker client subset required to prepare a
// freshly created named volume's root ownership, enabling deterministic unit
// tests for races, cancellation, carrier cleanup, and volume rollback.
type volumePrepAPI interface {
	VolumeInspect(ctx context.Context, volumeID string, options client.VolumeInspectOptions) (client.VolumeInspectResult, error)
	VolumeCreate(ctx context.Context, options client.VolumeCreateOptions) (client.VolumeCreateResult, error)
	VolumeRemove(ctx context.Context, volumeID string, options client.VolumeRemoveOptions) (client.VolumeRemoveResult, error)
	ContainerCreate(ctx context.Context, options client.ContainerCreateOptions) (client.ContainerCreateResult, error)
	ContainerRemove(ctx context.Context, containerID string, options client.ContainerRemoveOptions) (client.ContainerRemoveResult, error)
	CopyToContainer(ctx context.Context, containerID string, options client.CopyToContainerOptions) (client.CopyToContainerResult, error)
}

// buildWorkspaceVolumePrepArchive produces a PAX tar containing the volume root
// directory and its standard workspace subdirectories (workspace, uploads,
// outputs) owned by the configured non-root numeric UID/GID (supporting full
// 32-bit UID/GID values). Pre-creating these subdirectories prevents containerd/
// runc from auto-creating an image's WORKDIR (/mnt/user-data/workspace) as
// root:root before dropping privileges to the non-root workload user.
func buildWorkspaceVolumePrepArchive(dirName string, uid, gid uint64, modTime time.Time) ([]byte, error) {
	if dirName == "" || dirName == "." || dirName == ".." || strings.ContainsAny(dirName, "/\\\x00") {
		return nil, fmt.Errorf("invalid volume target directory name %q", dirName)
	}
	if uid == 0 || gid == 0 {
		return nil, errors.New("non-root numeric uid and gid are required for volume ownership preparation")
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	dirs := []string{
		dirName,
		path.Join(dirName, "workspace"),
		path.Join(dirName, "uploads"),
		path.Join(dirName, "outputs"),
	}
	for _, entryName := range dirs {
		hdr := &tar.Header{
			Name:     entryName,
			Typeflag: tar.TypeDir,
			Mode:     0o755,
			Uid:      int(uid),
			Gid:      int(gid),
			Size:     0,
			ModTime:  modTime.UTC(),
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// lockVolumePrep acquires an exclusive, context-cancellable per-volume lock so
// distinct workspaces initialize volumes concurrently while concurrent attempts
// targeting the same volumeName serialize cleanly without leaking map entries.
func (e *mobyEngine) lockVolumePrep(ctx context.Context, volumeName string) (func(), error) {
	e.volPrepLocksMu.Lock()
	if e.volPrepLocks == nil {
		e.volPrepLocks = make(map[string]*volPrepLockEntry)
	}
	entry, ok := e.volPrepLocks[volumeName]
	if !ok {
		entry = &volPrepLockEntry{sem: make(chan struct{}, 1)}
		e.volPrepLocks[volumeName] = entry
	}
	entry.refs++
	e.volPrepLocksMu.Unlock()

	select {
	case entry.sem <- struct{}{}:
		return func() {
			<-entry.sem
			e.volPrepLocksMu.Lock()
			entry.refs--
			if entry.refs == 0 {
				delete(e.volPrepLocks, volumeName)
			}
			e.volPrepLocksMu.Unlock()
		}, nil
	case <-ctx.Done():
		e.volPrepLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(e.volPrepLocks, volumeName)
		}
		e.volPrepLocksMu.Unlock()
		return nil, ctx.Err()
	}
}

// prepareWorkspaceVolumeOwnership initializes the root directory ownership of a
// newly created writable Docker named volume with the configured non-root
// numeric workload UID:GID using a never-started archive carrier container.
func (e *mobyEngine) prepareWorkspaceVolumeOwnership(ctx context.Context, image, volumeName, targetPath, user, namespace, controllerID string) error {
	unlock, err := e.lockVolumePrep(ctx, volumeName)
	if err != nil {
		return err
	}
	defer unlock()
	return prepareWorkspaceVolumeOwnershipWithAPI(ctx, e.client, image, volumeName, targetPath, user, namespace, controllerID)
}

// prepareWorkspaceVolumeOwnershipWithAPI checks whether volumeName already
// exists; if absent, it creates the volume stamped with a unique per-attempt
// label and verifies the returned volume carries that exact token before
// initializing root ownership or rolling back on failure (preventing any race
// with an external or sibling-engine VolumeCreate from modifying or deleting a
// volume we did not create).
func prepareWorkspaceVolumeOwnershipWithAPI(ctx context.Context, api volumePrepAPI, image, volumeName, targetPath, user, namespace, controllerID string) (retErr error) {
	if targetPath != instance.WorkspaceTargetPath || volumeName == "" {
		return nil
	}
	uid, gid, ok := parseNumericUIDGID(user)
	if !ok {
		return nil
	}

	// Only initialize brand-new volumes; existing volumes keep their exact
	// ownership, permissions (e.g., 0700), and modification times intact.
	if _, err := api.VolumeInspect(ctx, volumeName, client.VolumeInspectOptions{}); err == nil {
		return nil
	} else if !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("inspect workspace volume %q: %w", volumeName, err)
	}

	parentDir := path.Dir(targetPath)
	baseDir := path.Base(targetPath)
	archive, err := buildWorkspaceVolumePrepArchive(baseDir, uid, gid, time.Now().UTC())
	if err != nil {
		return err
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generate volume prep token: %w", err)
	}
	prepToken := hex.EncodeToString(rnd[:])
	carrierName := "sandbox-volprep-" + prepToken

	createdVol, err := api.VolumeCreate(ctx, client.VolumeCreateOptions{
		Name:   volumeName,
		Driver: "local",
		Labels: map[string]string{
			labelVolumePrepToken: prepToken,
		},
	})
	if err != nil {
		// If VolumeCreate failed due to a lost response or context cancellation
		// after Docker actually created the volume with our exact prepToken,
		// roll it back so an uninitialized root-owned volume is not left behind.
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer rbCancel()
		if inspected, inspErr := api.VolumeInspect(rbCtx, volumeName, client.VolumeInspectOptions{}); inspErr == nil &&
			inspected.Volume.Labels[labelVolumePrepToken] == prepToken {
			if _, volErr := api.VolumeRemove(rbCtx, volumeName, client.VolumeRemoveOptions{Force: false}); volErr != nil && !cerrdefs.IsNotFound(volErr) {
				return errors.Join(fmt.Errorf("create workspace volume %q: %w", volumeName, err), fmt.Errorf("rollback uninitialized workspace volume %q: %w", volumeName, volErr))
			}
		}
		return fmt.Errorf("create workspace volume %q: %w", volumeName, err)
	}
	// Docker's VolumeCreate is idempotent and returns an existing volume with
	// its original labels untouched. If another caller won the race between
	// VolumeInspect and VolumeCreate, our token will not match: do NOT mutate
	// its ownership and do NOT roll it back.
	if createdVol.Volume.Labels[labelVolumePrepToken] != prepToken {
		return nil
	}

	// Register deterministic cleanup BEFORE ContainerCreate so even if the
	// create response is lost or ctx cancels mid-flight, no orphan carrier or
	// uninitialized root-owned volume (owned by this exact prepToken) remains.
	removeTarget := carrierName
	volumePrepared := false
	defer func() {
		rmCtx, rmCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer rmCancel()
		if _, rmErr := api.ContainerRemove(rmCtx, removeTarget, client.ContainerRemoveOptions{Force: true}); rmErr != nil && !cerrdefs.IsNotFound(rmErr) {
			retErr = errors.Join(retErr, fmt.Errorf("remove volume prep carrier %q: %w", removeTarget, rmErr))
		}
		if !volumePrepared {
			if _, volErr := api.VolumeRemove(rmCtx, volumeName, client.VolumeRemoveOptions{Force: false}); volErr != nil && !cerrdefs.IsNotFound(volErr) {
				retErr = errors.Join(retErr, fmt.Errorf("rollback uninitialized workspace volume %q: %w", volumeName, volErr))
			}
		}
	}()

	labels := map[string]string{
		managedLabel:      "true",
		resourceKindLabel: ResourceKindVolumePrep,
		namespaceLabel:    namespace,
		controllerLabel:   controllerID,
	}

	created, err := api.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: carrierName,
		Config: &container.Config{
			Image:  image,
			Cmd:    []string{"/bin/true"},
			User:   user,
			Labels: labels,
		},
		HostConfig: &container.HostConfig{
			NetworkMode:    container.NetworkMode("none"),
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			AutoRemove:     false,
			ReadonlyRootfs: false, // Carrier is NEVER started; writable rootfs is required by Docker's archive API on parentDir.
			Mounts: []mount.Mount{
				{
					Type:          mount.TypeVolume,
					Source:        volumeName,
					Target:        targetPath,
					ReadOnly:      false,
					VolumeOptions: &mount.VolumeOptions{NoCopy: true},
				},
			},
		},
	})
	if err != nil {
		return fmt.Errorf("create volume prep carrier: %w", err)
	}
	if created.ID != "" {
		removeTarget = created.ID
	}

	if _, err := api.CopyToContainer(ctx, removeTarget, client.CopyToContainerOptions{
		DestinationPath:           parentDir,
		Content:                   bytes.NewReader(archive),
		AllowOverwriteDirWithFile: false,
		CopyUIDGID:                false,
	}); err != nil {
		return fmt.Errorf("apply volume root ownership (%s) on %q: %w", user, volumeName, err)
	}

	volumePrepared = true
	return nil
}
