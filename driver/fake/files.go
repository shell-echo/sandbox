package fake

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	pathpkg "path"
	"slices"
	"strings"
	"time"

	"github.com/shell-echo/sandbox/instance"
)

type fakeNodeKind uint8

const (
	fakeNodeFile fakeNodeKind = iota
	fakeNodeDir
	fakeNodeSymlink
)

type fakeNode struct {
	kind     fakeNodeKind
	data     []byte
	mode     uint32
	readOnly bool
	target   string
	modTime  time.Time
}

type fakeFS struct {
	nodes             map[string]*fakeNode
	projectedWritable bool
	projectedRoots    map[string]struct{}
}

func newFakeFS(projectedWritable bool, projectedRoot string) *fakeFS {
	root := instance.EffectiveProjectedMountPath(projectedRoot)
	projectedMode := uint32(0o555)
	if projectedWritable {
		projectedMode = 0o755
	}
	now := time.Now().UTC()
	return &fakeFS{
		projectedWritable: projectedWritable,
		projectedRoots:    map[string]struct{}{root: {}},
		nodes: map[string]*fakeNode{
			instance.WorkspaceTargetPath: {kind: fakeNodeDir, mode: 0o755, modTime: now},
			root:                         {kind: fakeNodeDir, mode: projectedMode, readOnly: !projectedWritable, modTime: now},
		},
	}
}

// ProjectedMountPath returns the driver's effective projected mount path.
func (d *Driver) ProjectedMountPath() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return instance.EffectiveProjectedMountPath(d.projectedMountPath)
}

// SetProjectedMountPath sets the default projected mount path for newly created
// and existing fake instances.
func (d *Driver) SetProjectedMountPath(mountPath string) {
	root := instance.EffectiveProjectedMountPath(mountPath)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.projectedMountPath = root
	for _, fs := range d.vfs {
		fs.ensureProjectedRoot(root)
	}
}

// SetProjectedWritable controls whether the projected mount root is writable for
// newly created and existing fake instances (useful for testing RO 403 behavior).
func (d *Driver) SetProjectedWritable(writable bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.projectedWritable = writable
	for _, fs := range d.vfs {
		fs.setProjectedWritable(writable)
	}
}

// SetInstanceProjectedWritable controls whether the projected mount root is
// writable for a specific fake instance.
func (d *Driver) SetInstanceProjectedWritable(id string, writable bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	fs, ok := d.vfs[id]
	if !ok {
		return fmt.Errorf("%w: %s", instance.ErrNotFound, id)
	}
	fs.setProjectedWritable(writable)
	return nil
}

func (fs *fakeFS) ensureProjectedRoot(projectedRoot string) string {
	root := instance.EffectiveProjectedMountPath(projectedRoot)
	if _, ok := fs.nodes[root]; !ok {
		mode := uint32(0o555)
		if fs.projectedWritable {
			mode = 0o755
		}
		fs.nodes[root] = &fakeNode{
			kind:     fakeNodeDir,
			mode:     mode,
			readOnly: !fs.projectedWritable,
			modTime:  time.Now().UTC(),
		}
	}
	if fs.projectedRoots == nil {
		fs.projectedRoots = make(map[string]struct{})
	}
	fs.projectedRoots[root] = struct{}{}
	return root
}

func (fs *fakeFS) setProjectedWritable(writable bool) {
	fs.projectedWritable = writable
	for rootPath := range fs.projectedRoots {
		if root, ok := fs.nodes[rootPath]; ok {
			root.readOnly = !writable
			if writable {
				root.mode = 0o755
			} else {
				root.mode = 0o555
			}
		}
	}
}

// InjectSymlink plants a symlink node inside a fake instance's in-memory VFS
// so security tests can exercise O_NOFOLLOW symlink blocking.
func (d *Driver) InjectSymlink(id, linkPath, target string) error {
	projectedRoot := d.ProjectedMountPath()
	cleaned, err := instance.ValidateFileTransferPathForRoot(linkPath, projectedRoot, false)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	fs, ok := d.vfs[id]
	if !ok {
		return fmt.Errorf("%w: %s", instance.ErrNotFound, id)
	}
	fs.ensureProjectedRoot(projectedRoot)
	if err := fs.mkdirAllUnchecked(pathpkg.Dir(cleaned), projectedRoot); err != nil {
		return err
	}
	fs.nodes[cleaned] = &fakeNode{
		kind:    fakeNodeSymlink,
		target:  target,
		mode:    0o777,
		modTime: time.Now().UTC(),
	}
	return nil
}

// InspectFileMode returns the stored POSIX mode of a file/dir inside a fake
// instance VFS (for test assertions on mode & read_only).
func (d *Driver) InspectFileMode(id, p string) (uint32, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fs, ok := d.vfs[id]
	if !ok {
		return 0, false
	}
	node, exists := fs.nodes[pathpkg.Clean(p)]
	if !exists {
		return 0, false
	}
	return node.mode, true
}

func (fs *fakeFS) mkdirAllUnchecked(dir, projectedRoot string) error {
	effRoot := instance.EffectiveProjectedMountPath(projectedRoot)
	if dir == instance.WorkspaceTargetPath || dir == effRoot {
		return nil
	}
	parts := ancestorDirs(dir, effRoot)
	now := time.Now().UTC()
	for _, p := range parts {
		if _, ok := fs.nodes[p]; !ok {
			fs.nodes[p] = &fakeNode{kind: fakeNodeDir, mode: 0o755, modTime: now}
		}
	}
	if _, ok := fs.nodes[dir]; !ok {
		fs.nodes[dir] = &fakeNode{kind: fakeNodeDir, mode: 0o755, modTime: now}
	}
	return nil
}

func rootOfPath(cleaned, projectedRoot string) string {
	if cleaned == instance.WorkspaceTargetPath || strings.HasPrefix(cleaned, instance.WorkspaceTargetPath+"/") {
		return instance.WorkspaceTargetPath
	}
	if instance.IsProjectedTargetPath(cleaned, projectedRoot) {
		return instance.EffectiveProjectedMountPath(projectedRoot)
	}
	return ""
}

// ancestorDirs returns every directory ancestor strictly below root up to dir's parent.
func ancestorDirs(cleaned, projectedRoot string) []string {
	root := rootOfPath(cleaned, projectedRoot)
	if root == "" || cleaned == root {
		return nil
	}
	rel := strings.TrimPrefix(cleaned, root+"/")
	segs := strings.Split(rel, "/")
	out := make([]string, 0, len(segs))
	out = append(out, root)
	cur := root
	for i := 0; i < len(segs)-1; i++ {
		cur = cur + "/" + segs[i]
		out = append(out, cur)
	}
	return out
}

func (fs *fakeFS) checkAncestorsNoSymlink(cleaned, projectedRoot string) error {
	for _, anc := range ancestorDirs(cleaned, projectedRoot) {
		node, ok := fs.nodes[anc]
		if !ok {
			continue
		}
		if node.kind == fakeNodeSymlink {
			return instance.ErrFileSymlinkBlocked
		}
		if node.kind != fakeNodeDir {
			return fmt.Errorf("%w: ancestor %q is not a directory", instance.ErrFilePathInvalid, anc)
		}
	}
	return nil
}

func (fs *fakeFS) ensureWriteRootAllowed(cleaned, projectedRoot string) error {
	if instance.IsProjectedTargetPath(cleaned, projectedRoot) && !fs.projectedWritable {
		return fmt.Errorf("%w: %s is read-only", instance.ErrFilePermissionDenied, instance.EffectiveProjectedMountPath(projectedRoot))
	}
	return nil
}

func (fs *fakeFS) ensureParentWritable(cleaned, projectedRoot string, createMissing bool) error {
	if err := fs.ensureWriteRootAllowed(cleaned, projectedRoot); err != nil {
		return err
	}
	ancs := ancestorDirs(cleaned, projectedRoot)
	now := time.Now().UTC()
	for i, anc := range ancs {
		node, ok := fs.nodes[anc]
		if !ok {
			if !createMissing {
				return instance.ErrFileNotFound
			}
			// Check previous parent is writable before creating missing subdir.
			if i > 0 {
				if prev, prevOK := fs.nodes[ancs[i-1]]; prevOK && (prev.readOnly || prev.mode&0o200 == 0) {
					return instance.ErrFilePermissionDenied
				}
			}
			fs.nodes[anc] = &fakeNode{kind: fakeNodeDir, mode: 0o755, modTime: now}
			continue
		}
		if node.kind == fakeNodeSymlink {
			return instance.ErrFileSymlinkBlocked
		}
		if node.kind != fakeNodeDir {
			return fmt.Errorf("%w: ancestor %q is not a directory", instance.ErrFilePathInvalid, anc)
		}
	}
	parent := pathpkg.Dir(cleaned)
	if pnode, ok := fs.nodes[parent]; ok && (pnode.readOnly || pnode.mode&0o200 == 0) {
		return instance.ErrFilePermissionDenied
	}
	return nil
}

func (d *Driver) runningFS(ctx context.Context, id string) (*fakeFS, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	state, exists := d.states[id]
	if !exists {
		return nil, fmt.Errorf("%w: %s", instance.ErrNotFound, id)
	}
	if state != runtimeRunning {
		return nil, fmt.Errorf("%w: %s is not running", instance.ErrInvalidTransition, id)
	}
	fs := d.vfs[id]
	if fs == nil {
		fs = newFakeFS(d.projectedWritable, d.projectedMountPath)
		d.vfs[id] = fs
	}
	return fs, nil
}

func (d *Driver) ReadFile(ctx context.Context, id string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		return instance.FileReadResult{}, err
	}
	d.mu.Lock()
	fs, err := d.runningFS(ctx, id)
	if err != nil {
		d.mu.Unlock()
		return instance.FileReadResult{}, err
	}
	fs.ensureProjectedRoot(normReq.ProjectedRoot)
	if err := fs.checkAncestorsNoSymlink(normReq.Path, normReq.ProjectedRoot); err != nil {
		d.mu.Unlock()
		return instance.FileReadResult{}, err
	}
	node, exists := fs.nodes[normReq.Path]
	if !exists {
		d.mu.Unlock()
		return instance.FileReadResult{}, instance.ErrFileNotFound
	}
	switch node.kind {
	case fakeNodeSymlink:
		d.mu.Unlock()
		return instance.FileReadResult{}, instance.ErrFileSymlinkBlocked
	case fakeNodeDir:
		d.mu.Unlock()
		return instance.FileReadResult{}, instance.ErrFileIsDirectory
	}
	if int64(len(node.data)) > normReq.MaxBytes {
		d.mu.Unlock()
		return instance.FileReadResult{}, fmt.Errorf("%w: file size %d exceeds max_bytes %d", instance.ErrFileTooLarge, len(node.data), normReq.MaxBytes)
	}
	payload := append([]byte(nil), node.data...)
	d.mu.Unlock()

	if dst != nil {
		if _, err := dst.Write(payload); err != nil {
			return instance.FileReadResult{}, err
		}
	}
	sum := sha256.Sum256(payload)
	return instance.FileReadResult{
		Path:      normReq.Path,
		SizeBytes: int64(len(payload)),
		SHA256:    hex.EncodeToString(sum[:]),
	}, nil
}

func (d *Driver) WriteFile(ctx context.Context, id string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		return instance.FileWriteResult{}, err
	}
	// Read entire payload bounded BEFORE taking driver lock or mutating VFS
	// so oversized/errored streams never mutate state.
	var payload []byte
	if src != nil {
		limited := io.LimitReader(src, instance.MaxFileTransferBytes+1)
		payload, err = io.ReadAll(limited)
		if err != nil {
			return instance.FileWriteResult{}, err
		}
		if int64(len(payload)) > instance.MaxFileTransferBytes {
			return instance.FileWriteResult{}, fmt.Errorf("%w: file exceeds %d bytes", instance.ErrFileTooLarge, instance.MaxFileTransferBytes)
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	fs, err := d.runningFS(ctx, id)
	if err != nil {
		return instance.FileWriteResult{}, err
	}
	fs.ensureProjectedRoot(normReq.ProjectedRoot)
	if err := fs.ensureParentWritable(normReq.Path, normReq.ProjectedRoot, true); err != nil {
		return instance.FileWriteResult{}, err
	}
	if existing, exists := fs.nodes[normReq.Path]; exists {
		switch existing.kind {
		case fakeNodeSymlink:
			return instance.FileWriteResult{}, instance.ErrFileSymlinkBlocked
		case fakeNodeDir:
			return instance.FileWriteResult{}, instance.ErrFileIsDirectory
		}
		if normReq.Append {
			if existing.readOnly || existing.mode&0o200 == 0 {
				return instance.FileWriteResult{}, instance.ErrFilePermissionDenied
			}
			if int64(len(existing.data)+len(payload)) > instance.MaxFileTransferBytes {
				return instance.FileWriteResult{}, fmt.Errorf("%w: appended file exceeds %d bytes", instance.ErrFileTooLarge, instance.MaxFileTransferBytes)
			}
			existing.data = append(existing.data, payload...)
			existing.modTime = time.Now().UTC()
			sum := sha256.Sum256(payload)
			return instance.FileWriteResult{
				Path:      normReq.Path,
				SizeBytes: int64(len(payload)),
				SHA256:    hex.EncodeToString(sum[:]),
				Appended:  true,
			}, nil
		}
	}
	mode := instance.EffectiveFileMode(normReq.Mode)
	fs.nodes[normReq.Path] = &fakeNode{
		kind:     fakeNodeFile,
		data:     payload,
		mode:     mode,
		readOnly: (mode & 0o200) == 0,
		modTime:  time.Now().UTC(),
	}
	sum := sha256.Sum256(payload)
	return instance.FileWriteResult{
		Path:      normReq.Path,
		SizeBytes: int64(len(payload)),
		SHA256:    hex.EncodeToString(sum[:]),
		Appended:  normReq.Append,
	}, nil
}

func (d *Driver) DeleteFile(ctx context.Context, id string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		return instance.FileDeleteResult{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	fs, err := d.runningFS(ctx, id)
	if err != nil {
		return instance.FileDeleteResult{}, err
	}
	fs.ensureProjectedRoot(normReq.ProjectedRoot)
	if err := fs.checkAncestorsNoSymlink(normReq.Path, normReq.ProjectedRoot); err != nil {
		return instance.FileDeleteResult{}, err
	}
	node, exists := fs.nodes[normReq.Path]
	if !exists {
		if normReq.IgnoreMissing {
			return instance.FileDeleteResult{Path: normReq.Path, Deleted: false}, nil
		}
		return instance.FileDeleteResult{}, instance.ErrFileNotFound
	}
	switch node.kind {
	case fakeNodeSymlink:
		return instance.FileDeleteResult{}, instance.ErrFileSymlinkBlocked
	case fakeNodeDir:
		return instance.FileDeleteResult{}, instance.ErrFileIsDirectory
	}
	if err := fs.ensureWriteRootAllowed(normReq.Path, normReq.ProjectedRoot); err != nil {
		return instance.FileDeleteResult{}, err
	}
	if pnode, ok := fs.nodes[pathpkg.Dir(normReq.Path)]; ok && (pnode.readOnly || pnode.mode&0o200 == 0) {
		return instance.FileDeleteResult{}, instance.ErrFilePermissionDenied
	}
	delete(fs.nodes, normReq.Path)
	return instance.FileDeleteResult{Path: normReq.Path, Deleted: true}, nil
}

type stagedTarEntry struct {
	rel   string
	isDir bool
	mode  uint32
	data  []byte
}

func (d *Driver) ExtractArchive(ctx context.Context, id string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	// Sanitize completely BEFORE locking or mutating VFS (zero-mutation-on-error).
	sanitized, err := instance.SanitizeTarArchive(tarStream, normReq.Gzipped, instance.ArchiveSanitizeOptions{})
	if err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	defer sanitized.Close()

	// Parse sanitized tar entries in memory for atomic VFS commit.
	var entries []stagedTarEntry
	tr := tar.NewReader(sanitized.File)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return instance.ArchiveExtractResult{}, fmt.Errorf("%w: %v", instance.ErrArchiveInvalid, err)
		}
		rel := strings.TrimSuffix(hdr.Name, "/")
		if rel == "" || rel == "." {
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			entries = append(entries, stagedTarEntry{
				rel:   rel,
				isDir: true,
				mode:  uint32(hdr.Mode & 0o777),
			})
			continue
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return instance.ArchiveExtractResult{}, err
		}
		entries = append(entries, stagedTarEntry{
			rel:   rel,
			isDir: false,
			mode:  uint32(hdr.Mode & 0o777),
			data:  data,
		})
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	fs, err := d.runningFS(ctx, id)
	if err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	fs.ensureProjectedRoot(normReq.ProjectedRoot)
	if err := fs.ensureWriteRootAllowed(normReq.Dest, normReq.ProjectedRoot); err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	if err := fs.checkAncestorsNoSymlink(normReq.Dest, normReq.ProjectedRoot); err != nil {
		return instance.ArchiveExtractResult{}, err
	}
	if destNode, exists := fs.nodes[normReq.Dest]; exists {
		if destNode.kind == fakeNodeSymlink {
			return instance.ArchiveExtractResult{}, instance.ErrFileSymlinkBlocked
		}
		if destNode.kind != fakeNodeDir {
			return instance.ArchiveExtractResult{}, fmt.Errorf("%w: dest is not a directory", instance.ErrFilePathInvalid)
		}
		if destNode.readOnly || destNode.mode&0o200 == 0 {
			return instance.ArchiveExtractResult{}, instance.ErrFilePermissionDenied
		}
	} else {
		if err := fs.ensureParentWritable(normReq.Dest, normReq.ProjectedRoot, true); err != nil {
			return instance.ArchiveExtractResult{}, err
		}
		fs.nodes[normReq.Dest] = &fakeNode{kind: fakeNodeDir, mode: 0o755, modTime: time.Now().UTC()}
	}

	// Pre-flight symlink validation across replace roots and non-replaced targets.
	replaceSet := make(map[string]struct{}, len(normReq.Replace))
	for _, cat := range normReq.Replace {
		replaceSet[cat] = struct{}{}
		catPath := normReq.Dest + "/" + cat
		if n, exists := fs.nodes[catPath]; exists && n.kind == fakeNodeSymlink {
			return instance.ArchiveExtractResult{}, instance.ErrFileSymlinkBlocked
		}
	}
	for _, e := range entries {
		top := strings.SplitN(e.rel, "/", 2)[0]
		if _, inReplace := replaceSet[top]; inReplace {
			continue
		}
		full := normReq.Dest + "/" + e.rel
		if err := fs.checkAncestorsNoSymlink(full, normReq.ProjectedRoot); err != nil {
			return instance.ArchiveExtractResult{}, err
		}
		if n, exists := fs.nodes[full]; exists {
			if n.kind == fakeNodeSymlink {
				return instance.ArchiveExtractResult{}, instance.ErrFileSymlinkBlocked
			}
			if !e.isDir && n.kind == fakeNodeDir {
				return instance.ArchiveExtractResult{}, instance.ErrFileIsDirectory
			}
			if e.isDir && n.kind != fakeNodeDir {
				return instance.ArchiveExtractResult{}, fmt.Errorf("%w: target %q is not a directory", instance.ErrFilePathInvalid, full)
			}
		}
	}

	now := time.Now().UTC()
	// Atomically replace listed subtrees (cleaning prior read_only trees cleanly).
	for _, cat := range normReq.Replace {
		catPath := normReq.Dest + "/" + cat
		prefix := catPath + "/"
		for p := range fs.nodes {
			if p == catPath || strings.HasPrefix(p, prefix) {
				delete(fs.nodes, p)
			}
		}
		dirMode := uint32(0o755)
		if normReq.ReadOnly {
			dirMode = 0o555
		}
		fs.nodes[catPath] = &fakeNode{
			kind:     fakeNodeDir,
			mode:     dirMode,
			readOnly: normReq.ReadOnly,
			modTime:  now,
		}
	}

	// Commit extracted entries.
	createdDirs := make(map[string]struct{})
	for _, e := range entries {
		full := normReq.Dest + "/" + e.rel
		for _, anc := range ancestorDirs(full, normReq.ProjectedRoot) {
			if anc == normReq.Dest || !strings.HasPrefix(anc, normReq.Dest+"/") {
				continue
			}
			if _, exists := fs.nodes[anc]; !exists {
				fs.nodes[anc] = &fakeNode{kind: fakeNodeDir, mode: 0o755, modTime: now}
				createdDirs[anc] = struct{}{}
			}
		}
		if e.isDir {
			mode := e.mode
			if mode == 0 {
				mode = 0o755
			}
			if normReq.ReadOnly {
				mode = 0o555
			}
			fs.nodes[full] = &fakeNode{
				kind:     fakeNodeDir,
				mode:     mode,
				readOnly: normReq.ReadOnly,
				modTime:  now,
			}
			continue
		}
		mode := e.mode
		if mode == 0 {
			mode = instance.DefaultFileMode
		}
		if normReq.ReadOnly {
			mode = 0o444
		}
		fs.nodes[full] = &fakeNode{
			kind:     fakeNodeFile,
			data:     e.data,
			mode:     mode,
			readOnly: normReq.ReadOnly || (mode&0o200) == 0,
			modTime:  now,
		}
	}
	if normReq.ReadOnly {
		for dpath := range createdDirs {
			if n, ok := fs.nodes[dpath]; ok && n.kind == fakeNodeDir {
				n.mode = 0o555
				n.readOnly = true
			}
		}
	}

	replaced := make([]string, 0, len(normReq.Replace))
	replaced = append(replaced, normReq.Replace...)
	return instance.ArchiveExtractResult{
		Dest:           normReq.Dest,
		FilesExtracted: sanitized.FilesCount,
		BytesExtracted: sanitized.BytesExtracted,
		Replaced:       replaced,
	}, nil
}

func (d *Driver) PackArchive(ctx context.Context, id string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	if req.ProjectedRoot == "" {
		req.ProjectedRoot = d.ProjectedMountPath()
	}
	normReq, err := req.Validate()
	if err != nil {
		return instance.ArchivePackResult{}, err
	}
	d.mu.Lock()
	fs, err := d.runningFS(ctx, id)
	if err != nil {
		d.mu.Unlock()
		return instance.ArchivePackResult{}, err
	}
	fs.ensureProjectedRoot(normReq.ProjectedRoot)
	if err := fs.checkAncestorsNoSymlink(normReq.Path, normReq.ProjectedRoot); err != nil {
		d.mu.Unlock()
		return instance.ArchivePackResult{}, err
	}
	rootNode, exists := fs.nodes[normReq.Path]
	if !exists {
		d.mu.Unlock()
		return instance.ArchivePackResult{}, instance.ErrFileNotFound
	}
	if rootNode.kind == fakeNodeSymlink {
		d.mu.Unlock()
		return instance.ArchivePackResult{}, instance.ErrFileSymlinkBlocked
	}

	type packItem struct {
		arcname string
		isDir   bool
		mode    uint32
		data    []byte
		modTime time.Time
	}
	var items []packItem
	var filesPacked int
	var bytesPacked int64

	if rootNode.kind == fakeNodeFile {
		if int64(len(rootNode.data)) > normReq.MaxBytes {
			d.mu.Unlock()
			return instance.ArchivePackResult{}, fmt.Errorf("%w: file exceeds max_bytes %d", instance.ErrFileTooLarge, normReq.MaxBytes)
		}
		filesPacked = 1
		bytesPacked = int64(len(rootNode.data))
		items = append(items, packItem{
			arcname: pathpkg.Base(normReq.Path),
			isDir:   false,
			mode:    rootNode.mode,
			data:    append([]byte(nil), rootNode.data...),
			modTime: rootNode.modTime,
		})
	} else {
		prefix := normReq.Path + "/"
		paths := make([]string, 0)
		for p := range fs.nodes {
			if strings.HasPrefix(p, prefix) {
				paths = append(paths, p)
			}
		}
		slices.Sort(paths)
		for _, p := range paths {
			node := fs.nodes[p]
			if node.kind == fakeNodeSymlink {
				continue
			}
			// Skip descendants underneath any symlink ancestor inside the tree.
			if err := fs.checkAncestorsNoSymlink(p, normReq.ProjectedRoot); err != nil {
				continue
			}
			rel := strings.TrimPrefix(p, prefix)
			if node.kind == fakeNodeDir {
				items = append(items, packItem{
					arcname: rel + "/",
					isDir:   true,
					mode:    node.mode,
					modTime: node.modTime,
				})
				continue
			}
			filesPacked++
			if filesPacked > normReq.MaxFiles {
				d.mu.Unlock()
				return instance.ArchivePackResult{}, fmt.Errorf("%w: archive exceeds max_files %d", instance.ErrFileTooLarge, normReq.MaxFiles)
			}
			if bytesPacked+int64(len(node.data)) > normReq.MaxBytes {
				d.mu.Unlock()
				return instance.ArchivePackResult{}, fmt.Errorf("%w: archive exceeds max_bytes %d", instance.ErrFileTooLarge, normReq.MaxBytes)
			}
			bytesPacked += int64(len(node.data))
			items = append(items, packItem{
				arcname: rel,
				isDir:   false,
				mode:    node.mode,
				data:    append([]byte(nil), node.data...),
				modTime: node.modTime,
			})
		}
	}
	d.mu.Unlock()

	if dst == nil {
		dst = io.Discard
	}
	tw := tar.NewWriter(dst)
	for _, item := range items {
		if item.isDir {
			if err := tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir,
				Name:     item.arcname,
				Mode:     int64(item.mode & 0o777),
				ModTime:  item.modTime,
				Format:   tar.FormatPAX,
			}); err != nil {
				_ = tw.Close()
				return instance.ArchivePackResult{}, err
			}
			continue
		}
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     item.arcname,
			Mode:     int64(item.mode & 0o777),
			Size:     int64(len(item.data)),
			ModTime:  item.modTime,
			Format:   tar.FormatPAX,
		}); err != nil {
			_ = tw.Close()
			return instance.ArchivePackResult{}, err
		}
		if len(item.data) > 0 {
			if _, err := tw.Write(item.data); err != nil {
				_ = tw.Close()
				return instance.ArchivePackResult{}, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return instance.ArchivePackResult{}, err
	}
	return instance.ArchivePackResult{
		Path:        normReq.Path,
		FilesPacked: filesPacked,
		BytesPacked: bytesPacked,
	}, nil
}

// Slot-scoped file transfer wrappers structurally satisfy
// composable.SlotFileTransferDriver without importing internal/composable.
func (d *Driver) ReadSlotFile(ctx context.Context, slotID, _ string, req instance.FileReadRequest, dst io.Writer) (instance.FileReadResult, error) {
	return d.ReadFile(ctx, slotID, req, dst)
}

func (d *Driver) WriteSlotFile(ctx context.Context, slotID, _ string, req instance.FileWriteRequest, src io.Reader) (instance.FileWriteResult, error) {
	return d.WriteFile(ctx, slotID, req, src)
}

func (d *Driver) DeleteSlotFile(ctx context.Context, slotID, _ string, req instance.FileDeleteRequest) (instance.FileDeleteResult, error) {
	return d.DeleteFile(ctx, slotID, req)
}

func (d *Driver) ExtractSlotArchive(ctx context.Context, slotID, _ string, req instance.ArchiveExtractRequest, tarStream io.Reader) (instance.ArchiveExtractResult, error) {
	return d.ExtractArchive(ctx, slotID, req, tarStream)
}

func (d *Driver) PackSlotArchive(ctx context.Context, slotID, _ string, req instance.ArchivePackRequest, dst io.Writer) (instance.ArchivePackResult, error) {
	return d.PackArchive(ctx, slotID, req, dst)
}

var _ instance.FileTransferDriver = (*Driver)(nil)
