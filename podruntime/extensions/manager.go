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
	MaxBundleFiles       = 1024
	MaxBundleTotalBytes  = 64 << 20 // 64 MiB per dynamic extension bundle
	versionsSubdirName   = ".versions"
	maxProvenanceLen     = 256
	defaultKeepVersionsN = 4
)

var (
	validBundleName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)

	ErrInvalidBundle   = errors.New("invalid extension bundle")
	ErrBundleNotFound  = errors.New("extension bundle not found")
	ErrDigestMismatch  = errors.New("extension bundle digest mismatch")
	ErrUntrustedBundle = errors.New("extension bundle failed provenance policy")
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
	Provenance  string            `json:"provenance,omitempty"`  // publisher/attestation identity (e.g. "registry:internal/tools@sha256:...")
	Entrypoints map[string]string `json:"entrypoints,omitempty"` // logical tool name -> relative script/bin path
	Env         map[string]string `json:"env,omitempty"`         // validated via capabilities.ValidateEnvMap
	Files       []BundleFile      `json:"files"`
}

// BundleInfo is the persisted metadata for an installed extension bundle.
type BundleInfo struct {
	Name          string            `json:"name"`
	Version       string            `json:"version,omitempty"`
	Description   string            `json:"description,omitempty"`
	Provenance    string            `json:"provenance,omitempty"`
	BundleSHA256  string            `json:"bundle_sha256"`
	ImmutablePath string            `json:"immutable_path,omitempty"` // relative immutable dir under <root> (e.g. ".versions/<name>/<digest16>")
	Entrypoints   map[string]string `json:"entrypoints,omitempty"`
	Env           map[string]string `json:"env,omitempty"`
	FileCount     int               `json:"file_count"`
	TotalBytes    int64             `json:"total_bytes"`
	InstalledAt   time.Time         `json:"installed_at"`
}

// Policy enforces optional provenance attestation rules on installed bundles.
type Policy struct {
	RequireProvenance         bool
	AllowedProvenancePrefixes []string
}

// Manager manages dynamic read-only extension bundles under root using
// immutable content-addressed version directories (.versions/<name>/<digest16>)
// and atomic relative symlink promotion (<root>/<name>) so updating a bundle
// never breaks already-running processes (ADR 0066).
type Manager struct {
	root   string
	policy Policy
	mu     sync.Mutex
}

func NewManager(root string) (*Manager, error) {
	return NewManagerWithPolicy(root, Policy{})
}

func NewManagerWithPolicy(root string, policy Policy) (*Manager, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("extensions root is required")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(root, versionsSubdirName), 0o755); err != nil {
		return nil, err
	}
	cp := Policy{
		RequireProvenance:         policy.RequireProvenance,
		AllowedProvenancePrefixes: append([]string(nil), policy.AllowedProvenancePrefixes...),
	}
	return &Manager{root: root, policy: cp}, nil
}

func validateProvenance(raw string, pol Policy) (string, error) {
	p := strings.TrimSpace(raw)
	if len(p) > maxProvenanceLen {
		return "", fmt.Errorf("%w: provenance exceeds %d bytes", ErrInvalidBundle, maxProvenanceLen)
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] >= 0x7f {
			return "", fmt.Errorf("%w: provenance contains non-printable ASCII", ErrInvalidBundle)
		}
	}
	if pol.RequireProvenance && p == "" {
		return "", fmt.Errorf("%w: bundle provenance is required", ErrUntrustedBundle)
	}
	if len(pol.AllowedProvenancePrefixes) > 0 {
		if p == "" {
			return "", fmt.Errorf("%w: bundle provenance is required by allowlist policy", ErrUntrustedBundle)
		}
		matched := false
		for _, prefix := range pol.AllowedProvenancePrefixes {
			if prefix != "" && strings.HasPrefix(p, prefix) {
				matched = true
				break
			}
		}
		if !matched {
			return "", fmt.Errorf("%w: provenance %q does not match allowed prefixes", ErrUntrustedBundle, p)
		}
	}
	return p, nil
}

// Install validates, stages, and publishes a user extension bundle atomically
// under <root>/<name> with read-only permissions (0555 for executable scripts,
// 0444 for data/code files).
func (m *Manager) Install(req InstallRequest) (BundleInfo, error) {
	if !validBundleName.MatchString(req.Name) {
		return BundleInfo{}, fmt.Errorf("%w: name %q must match %s", ErrInvalidBundle, req.Name, validBundleName.String())
	}
	provenance, err := validateProvenance(req.Provenance, m.policy)
	if err != nil {
		return BundleInfo{}, err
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
		Provenance  string            `json:"provenance,omitempty"`
		Entrypoints map[string]string `json:"entrypoints"`
		Env         map[string]string `json:"env"`
		Files       []digestFile      `json:"files"`
	}{
		Name:        req.Name,
		Version:     req.Version,
		Provenance:  provenance,
		Entrypoints: cleanEntrypoints,
		Env:         req.Env,
		Files:       dFiles,
	})
	if err != nil {
		return BundleInfo{}, err
	}
	bsum := sha256.Sum256(digestPayload)
	digestHex := hex.EncodeToString(bsum[:])
	bundleSHA := "sha256:" + digestHex
	relVersionPath := filepath.ToSlash(filepath.Join(versionsSubdirName, req.Name, digestHex))

	info := BundleInfo{
		Name:          req.Name,
		Version:       req.Version,
		Description:   req.Description,
		Provenance:    provenance,
		BundleSHA256:  bundleSHA,
		ImmutablePath: relVersionPath,
		Entrypoints:   cleanEntrypoints,
		Env:           req.Env,
		FileCount:     len(prepared),
		TotalBytes:    totalBytes,
		InstalledAt:   time.Now().UTC(),
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	versionsParent := filepath.Join(m.root, versionsSubdirName, req.Name)
	if err := os.MkdirAll(versionsParent, 0o755); err != nil {
		return BundleInfo{}, err
	}
	versionDir := filepath.Join(versionsParent, digestHex)

	// Only materialize versionDir if this full-SHA256 content-addressed version
	// does not already exist on disk; fail closed on unexpected stat errors or
	// digest mismatch in an existing directory.
	existingFI, statErr := os.Lstat(versionDir)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return BundleInfo{}, fmt.Errorf("stat extension version dir: %w", statErr)
	}
	if statErr == nil {
		if !existingFI.IsDir() || existingFI.Mode()&os.ModeSymlink != 0 {
			return BundleInfo{}, fmt.Errorf("%w: corrupted version path %q", ErrInvalidBundle, versionDir)
		}
		rawExisting, rErr := os.ReadFile(filepath.Join(versionDir, ".bundle-manifest.json"))
		if rErr != nil {
			return BundleInfo{}, fmt.Errorf("%w: unreadable existing version manifest", ErrDigestMismatch)
		}
		var existingInfo BundleInfo
		if err := json.Unmarshal(rawExisting, &existingInfo); err != nil || existingInfo.BundleSHA256 != bundleSHA {
			return BundleInfo{}, fmt.Errorf("%w: existing version digest mismatch", ErrDigestMismatch)
		}
	} else {
		stageDir, err := os.MkdirTemp(versionsParent, ".ext-stage-*")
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
		mf, err := os.OpenFile(filepath.Join(stageDir, ".bundle-manifest.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return BundleInfo{}, err
		}
		if _, err := mf.Write(metaRaw); err != nil {
			_ = mf.Close()
			return BundleInfo{}, err
		}
		if err := mf.Chmod(0o444); err != nil {
			_ = mf.Close()
			return BundleInfo{}, err
		}
		if err := mf.Sync(); err != nil {
			_ = mf.Close()
			return BundleInfo{}, err
		}
		if err := mf.Close(); err != nil {
			return BundleInfo{}, err
		}
		if err := os.Chmod(stageDir, 0o755); err != nil {
			return BundleInfo{}, err
		}
		if err := os.Rename(stageDir, versionDir); err != nil {
			return BundleInfo{}, err
		}
		cleanup = false
		if dfd, dErr := unix.Open(versionsParent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); dErr == nil {
			_ = unix.Fsync(dfd)
			_ = unix.Close(dfd)
		}
	}

	// Atomically promote <root>/<name> via a relative symlink to
	// .versions/<name>/<digestHex> so running processes referencing older
	// versions keep reading immutable files undisturbed.
	finalLink := filepath.Join(m.root, req.Name)
	var legacyBackup string
	if fi, err := os.Lstat(finalLink); err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir() {
		// Stage legacy non-symlink directory under a unique hidden path and
		// roll it back if symlink publication fails!
		tmpBackup, bErr := os.MkdirTemp(m.root, ".ext-legacy-*")
		if bErr != nil {
			return BundleInfo{}, bErr
		}
		_ = os.Remove(tmpBackup)
		if err := os.Rename(finalLink, tmpBackup); err != nil {
			return BundleInfo{}, err
		}
		legacyBackup = tmpBackup
	}
	tmpLink := filepath.Join(m.root, fmt.Sprintf(".ext-link-%s-%d", req.Name, time.Now().UnixNano()))
	_ = os.Remove(tmpLink)
	if err := os.Symlink(relVersionPath, tmpLink); err != nil {
		if legacyBackup != "" {
			_ = os.Rename(legacyBackup, finalLink)
		}
		return BundleInfo{}, err
	}
	if err := os.Rename(tmpLink, finalLink); err != nil {
		_ = os.Remove(tmpLink)
		if legacyBackup != "" {
			_ = os.Rename(legacyBackup, finalLink)
		}
		return BundleInfo{}, err
	}
	if legacyBackup != "" {
		_ = chmodWritableTree(legacyBackup)
		_ = os.RemoveAll(legacyBackup)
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
		if strings.HasPrefix(de.Name(), ".") {
			continue
		}
		if !de.IsDir() && de.Type()&os.ModeSymlink == 0 {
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
	fi, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return ErrBundleNotFound
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(target); err != nil {
			return err
		}
	} else {
		_ = chmodWritableTree(target)
		if err := os.RemoveAll(target); err != nil {
			return err
		}
	}
	// Remove version history only when the bundle itself is explicitly deleted.
	versionsDir := filepath.Join(m.root, versionsSubdirName, name)
	if _, vErr := os.Lstat(versionsDir); vErr == nil {
		_ = chmodWritableTree(versionsDir)
		_ = os.RemoveAll(versionsDir)
	}
	if dfd, dErr := unix.Open(m.root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); dErr == nil {
		_ = unix.Fsync(dfd)
		_ = unix.Close(dfd)
	}
	return nil
}

// PruneOldVersions removes inactive immutable version directories for name
// while ALWAYS preserving the currently active symlink target.
func (m *Manager) PruneOldVersions(name string, keepInactive int) (int, error) {
	if !validBundleName.MatchString(name) {
		return 0, ErrInvalidBundle
	}
	if keepInactive < 0 {
		keepInactive = defaultKeepVersionsN
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	linkTarget, err := os.Readlink(filepath.Join(m.root, name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, ErrBundleNotFound
		}
		return 0, fmt.Errorf("read active bundle link for %q: %w", name, err)
	}
	activeDigest := filepath.Base(linkTarget)
	versionsDir := filepath.Join(m.root, versionsSubdirName, name)
	entries, err := os.ReadDir(versionsDir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	type verEntry struct {
		name    string
		modTime time.Time
	}
	var inactive []verEntry
	for _, de := range entries {
		if !de.IsDir() || strings.HasPrefix(de.Name(), ".") || de.Name() == activeDigest {
			continue
		}
		fi, err := de.Info()
		if err != nil {
			continue
		}
		inactive = append(inactive, verEntry{name: de.Name(), modTime: fi.ModTime()})
	}
	sort.Slice(inactive, func(i, j int) bool { return inactive[i].modTime.After(inactive[j].modTime) })
	pruned := 0
	for i := keepInactive; i < len(inactive); i++ {
		dir := filepath.Join(versionsDir, inactive[i].name)
		_ = chmodWritableTree(dir)
		if err := os.RemoveAll(dir); err == nil {
			pruned++
		}
	}
	return pruned, nil
}

func chmodWritableTree(root string) error {
	return filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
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
