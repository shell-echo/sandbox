// Package extensions implements dynamic, content-addressed, read-only user
// capability bundles for sandbox runtimes.
//
// Users and downstream platform developers can inject custom scripts, code
// libraries, CLI utilities, or Agent skills into a running Pod without
// rebuilding base images:
//   - Supervisor validates each bundle's manifest, path hygiene, env safety
//     (reusing capabilities.ValidateEnvMap), and per-file SHA-256 digests.
//   - Bundles are staged and published atomically under <root>/<name> with
//     read-only permissions (0444/0555) so worker/browser containers can mount
//     the extensions volume kernel read-only (ReadOnly: true) and execute or
//     import user-provided capabilities safely.
package extensions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shell-echo/sandbox/capabilities"
	podws "github.com/shell-echo/sandbox/podruntime/workspace"
)

const (
	MaxBundleFiles      = 1024
	MaxBundleTotalBytes = 64 << 20 // 64 MiB per dynamic extension bundle
)

var (
	validBundleName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)

	ErrInvalidBundle  = errors.New("invalid extension bundle")
	ErrBundleNotFound = errors.New("extension bundle not found")
	ErrDigestMismatch = errors.New("extension bundle digest mismatch")
)

// BundleFile describes one file inside a user-supplied extension bundle.
type BundleFile struct {
	Path       string `json:"path"`
	Executable bool   `json:"executable,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Content    []byte `json:"content"`
}

// InstallRequest defines a dynamic user extension bundle (custom scripts,
// code, tools, or skills) to install into the Pod's read-only extensions root.
type InstallRequest struct {
	Name        string            `json:"name"`
	Version     string            `json:"version,omitempty"`
	Description string            `json:"description,omitempty"`
	Entrypoints map[string]string `json:"entrypoints,omitempty"` // logical tool name -> relative script/bin path
	Env         map[string]string `json:"env,omitempty"`         // validated via capabilities.ValidateEnvMap
	Files       []BundleFile      `json:"files"`
}

// BundleInfo is the persisted metadata for an installed extension bundle.
type BundleInfo struct {
	Name         string            `json:"name"`
	Version      string            `json:"version,omitempty"`
	Description  string            `json:"description,omitempty"`
	BundleSHA256 string            `json:"bundle_sha256"`
	Entrypoints  map[string]string `json:"entrypoints,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	FileCount    int               `json:"file_count"`
	TotalBytes   int64             `json:"total_bytes"`
	InstalledAt  time.Time         `json:"installed_at"`
}

// Manager manages dynamic read-only extension bundles under root.
type Manager struct {
	root string
	mu   sync.Mutex
}

func NewManager(root string) (*Manager, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("extensions root is required")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	return &Manager{root: root}, nil
}

// Install validates, stages, and publishes a user extension bundle atomically
// under <root>/<name> with read-only permissions (0555 for executable scripts,
// 0444 for data/code files).
func (m *Manager) Install(req InstallRequest) (BundleInfo, error) {
	if !validBundleName.MatchString(req.Name) {
		return BundleInfo{}, fmt.Errorf("%w: name %q must match %s", ErrInvalidBundle, req.Name, validBundleName.String())
	}
	if len(req.Files) == 0 || len(req.Files) > MaxBundleFiles {
		return BundleInfo{}, fmt.Errorf("%w: file count %d out of bounds (1..%d)", ErrInvalidBundle, len(req.Files), MaxBundleFiles)
	}
	if len(req.Env) > 0 {
		if err := capabilities.ValidateEnvMap(req.Env); err != nil {
			return BundleInfo{}, fmt.Errorf("%w: %v", ErrInvalidBundle, err)
		}
	}

	seen := make(map[string]bool, len(req.Files))
	var totalBytes int64
	type preparedFile struct {
		clean      string
		executable bool
		sha        string
		content    []byte
	}
	prepared := make([]preparedFile, 0, len(req.Files))
	for _, f := range req.Files {
		clean, err := podws.NormalizeRelativePath(f.Path)
		if err != nil {
			return BundleInfo{}, fmt.Errorf("%w: unsafe file path %q", ErrInvalidBundle, f.Path)
		}
		if clean == ".bundle-manifest.json" {
			return BundleInfo{}, fmt.Errorf("%w: reserved manifest filename", ErrInvalidBundle)
		}
		if seen[clean] {
			return BundleInfo{}, fmt.Errorf("%w: duplicate file %q", ErrInvalidBundle, clean)
		}
		seen[clean] = true
		totalBytes += int64(len(f.Content))
		if totalBytes > MaxBundleTotalBytes {
			return BundleInfo{}, fmt.Errorf("%w: bundle size exceeds %d bytes", ErrInvalidBundle, MaxBundleTotalBytes)
		}
		sum := sha256.Sum256(f.Content)
		actualSHA := hex.EncodeToString(sum[:])
		if f.SHA256 != "" && strings.ToLower(f.SHA256) != actualSHA {
			return BundleInfo{}, fmt.Errorf("%w: file %q sha256 mismatch", ErrDigestMismatch, clean)
		}
		prepared = append(prepared, preparedFile{
			clean:      clean,
			executable: f.Executable,
			sha:        actualSHA,
			content:    f.Content,
		})
	}

	// Verify declared entrypoints reference actual normalized files in the bundle.
	cleanEntrypoints := make(map[string]string, len(req.Entrypoints))
	for alias, rel := range req.Entrypoints {
		if !validBundleName.MatchString(alias) {
			return BundleInfo{}, fmt.Errorf("%w: invalid entrypoint alias %q", ErrInvalidBundle, alias)
		}
		cleanRel, err := podws.NormalizeRelativePath(rel)
		if err != nil || !seen[cleanRel] {
			return BundleInfo{}, fmt.Errorf("%w: entrypoint %q target %q not found in bundle", ErrInvalidBundle, alias, rel)
		}
		cleanEntrypoints[alias] = cleanRel
	}

	sort.Slice(prepared, func(i, j int) bool { return prepared[i].clean < prepared[j].clean })
	// Compute canonical bundle digest over full execution metadata (name,
	// version, entrypoints, env, and sorted files with executable flags & hashes).
	type digestFile struct {
		Path       string `json:"path"`
		Executable bool   `json:"executable"`
		SHA256     string `json:"sha256"`
	}
	dFiles := make([]digestFile, 0, len(prepared))
	for _, pf := range prepared {
		dFiles = append(dFiles, digestFile{Path: pf.clean, Executable: pf.executable, SHA256: pf.sha})
	}
	digestPayload, err := json.Marshal(struct {
		Name        string            `json:"name"`
		Version     string            `json:"version"`
		Entrypoints map[string]string `json:"entrypoints"`
		Env         map[string]string `json:"env"`
		Files       []digestFile      `json:"files"`
	}{
		Name:        req.Name,
		Version:     req.Version,
		Entrypoints: cleanEntrypoints,
		Env:         req.Env,
		Files:       dFiles,
	})
	if err != nil {
		return BundleInfo{}, err
	}
	bsum := sha256.Sum256(digestPayload)
	bundleSHA := "sha256:" + hex.EncodeToString(bsum[:])

	info := BundleInfo{
		Name:         req.Name,
		Version:      req.Version,
		Description:  req.Description,
		BundleSHA256: bundleSHA,
		Entrypoints:  cleanEntrypoints,
		Env:          req.Env,
		FileCount:    len(prepared),
		TotalBytes:   totalBytes,
		InstalledAt:  time.Now().UTC(),
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	stageDir, err := os.MkdirTemp(m.root, ".ext-stage-*")
	if err != nil {
		return BundleInfo{}, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = chmodWritableTree(stageDir)
			_ = os.RemoveAll(stageDir)
		}
	}()

	for _, pf := range prepared {
		dest := filepath.Join(stageDir, filepath.FromSlash(pf.clean))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return BundleInfo{}, err
		}
		perm := os.FileMode(0o444)
		if pf.executable {
			perm = 0o555
		}
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return BundleInfo{}, err
		}
		if _, err := f.Write(pf.content); err != nil {
			_ = f.Close()
			return BundleInfo{}, err
		}
		if err := f.Chmod(perm); err != nil {
			_ = f.Close()
			return BundleInfo{}, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return BundleInfo{}, err
		}
		if err := f.Close(); err != nil {
			return BundleInfo{}, err
		}
	}

	metaRaw, err := json.Marshal(info)
	if err != nil {
		return BundleInfo{}, err
	}
	if err := os.WriteFile(filepath.Join(stageDir, ".bundle-manifest.json"), metaRaw, 0o444); err != nil {
		return BundleInfo{}, err
	}

	finalDir := filepath.Join(m.root, req.Name)
	var oldDir string
	if _, err := os.Lstat(finalDir); err == nil {
		tmpOld, oErr := os.MkdirTemp(m.root, ".ext-old-*")
		if oErr != nil {
			return BundleInfo{}, oErr
		}
		_ = os.Remove(tmpOld)
		oldDir = tmpOld
		if err := os.Rename(finalDir, oldDir); err != nil {
			return BundleInfo{}, err
		}
	}
	if err := os.Rename(stageDir, finalDir); err != nil {
		if oldDir != "" {
			_ = os.Rename(oldDir, finalDir)
		}
		return BundleInfo{}, err
	}
	cleanup = false
	if oldDir != "" {
		_ = chmodWritableTree(oldDir)
		_ = os.RemoveAll(oldDir)
	}
	if dfd, dErr := unix.Open(m.root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); dErr == nil {
		_ = unix.Fsync(dfd)
		_ = unix.Close(dfd)
	}
	return info, nil
}

func (m *Manager) List() ([]BundleInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entries, err := os.ReadDir(m.root)
	if err != nil {
		return nil, err
	}
	var out []BundleInfo
	for _, de := range entries {
		if !de.IsDir() || strings.HasPrefix(de.Name(), ".") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(m.root, de.Name(), ".bundle-manifest.json"))
		if err != nil {
			continue
		}
		var info BundleInfo
		if err := json.Unmarshal(raw, &info); err == nil {
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Manager) Remove(name string) error {
	if !validBundleName.MatchString(name) {
		return ErrInvalidBundle
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	target := filepath.Join(m.root, name)
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		return ErrBundleNotFound
	}
	_ = chmodWritableTree(target)
	if err := os.RemoveAll(target); err != nil {
		return err
	}
	if dfd, dErr := unix.Open(m.root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); dErr == nil {
		_ = unix.Fsync(dfd)
		_ = unix.Close(dfd)
	}
	return nil
}

func chmodWritableTree(root string) error {
	return filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
}
