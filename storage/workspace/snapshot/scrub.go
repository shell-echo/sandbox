package snapshot

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
)

const maxScrubbedPathsRecorded = 4096

// DefaultLimits returns normalized default snapshot archive limits.
func DefaultLimits() Limits {
	return (Limits{}).Normalized()
}

// ScrubReport lists workspace paths stripped during pre-clone credential
// scrubbing along with the resulting archive digest and entry count.
type ScrubReport struct {
	RemovedPaths  []string
	ArchiveSHA256 string
	ArchiveBytes  int64
	ExpandedBytes int64
	EntryCount    int
}

// DefaultSensitivePathMatchers reports whether a normalized tar entry path
// matches a well-known credential, secret, or browser session artifact that
// must not propagate across cloned workspaces (ADR 0058).
func IsSensitiveClonePath(relPath string) bool {
	cleaned := strings.TrimPrefix(strings.TrimSuffix(path.Clean(relPath), "/"), "./")
	if cleaned == "" || cleaned == "." {
		return false
	}
	parts := strings.Split(cleaned, "/")
	for _, seg := range parts {
		lower := strings.ToLower(seg)
		switch lower {
		case ".aws", ".ssh", ".kube", ".gnupg", ".docker":
			return true
		}
	}
	base := parts[len(parts)-1]
	lowerBase := strings.ToLower(base)
	switch lowerBase {
	case ".env", ".git-credentials", ".netrc", ".npmrc", ".pypirc",
		"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
		"cookies", "cookies-journal", "cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm",
		"login data", "login data-journal", "logins.json", "key4.db", "cert9.db",
		"web data", "web data-journal", "history", "history-journal",
		"local state", "sessionstore.jsonlz4", "recovery.jsonlz4",
		"credentials.json", "service-account.json":
		return true
	}
	if strings.HasPrefix(lowerBase, ".env.") && !strings.HasSuffix(lowerBase, ".example") && !strings.HasSuffix(lowerBase, ".sample") {
		return true
	}
	if strings.HasSuffix(lowerBase, ".pem") || strings.HasSuffix(lowerBase, ".key") || strings.HasSuffix(lowerBase, ".p12") {
		return true
	}
	return false
}

// ScrubTarStream copies a workspace tar stream from src to dst while removing
// entries matched by IsSensitiveClonePath (or custom matcher when provided).
func ScrubTarStream(ctx context.Context, src io.Reader, dst io.Writer, limits Limits, extraMatcher func(string) bool) (ScrubReport, error) {
	if err := ctx.Err(); err != nil {
		return ScrubReport{}, err
	}
	limits = limits.Normalized()
	tr := tar.NewReader(src)
	hasher := sha256.New()
	bw := &boundedHashWriter{dst: dst, hasher: hasher, limit: limits.MaxArchiveBytes}
	tw := tar.NewWriter(bw)

	var report ScrubReport
	for {
		if err := ctx.Err(); err != nil {
			_ = tw.Close()
			return ScrubReport{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = tw.Close()
			return ScrubReport{}, fmt.Errorf("read tar entry for scrub: %w", err)
		}
		if hdr.Size < 0 || hdr.Size > limits.MaxFileBytes {
			_ = tw.Close()
			return ScrubReport{}, fmt.Errorf("%w: entry %q exceeds max file size", ErrLimitExceeded, hdr.Name)
		}
		if IsSensitiveClonePath(hdr.Name) || (extraMatcher != nil && extraMatcher(hdr.Name)) {
			if len(report.RemovedPaths) < maxScrubbedPathsRecorded {
				report.RemovedPaths = append(report.RemovedPaths, hdr.Name)
			}
			if hdr.Size > 0 {
				if report.ExpandedBytes+hdr.Size > limits.MaxExpandedBytes {
					_ = tw.Close()
					return ScrubReport{}, fmt.Errorf("%w: scrubbed entry %q exceeds expanded byte ceiling", ErrLimitExceeded, hdr.Name)
				}
				n, err := io.Copy(io.Discard, io.LimitReader(tr, hdr.Size))
				if err != nil {
					_ = tw.Close()
					return ScrubReport{}, fmt.Errorf("skip scrubbed entry %q: %w", hdr.Name, err)
				}
				report.ExpandedBytes += n
			}
			continue
		}
		report.EntryCount++
		if report.EntryCount > limits.MaxEntries {
			_ = tw.Close()
			return ScrubReport{}, fmt.Errorf("%w: scrubbed archive exceeds %d entries", ErrLimitExceeded, limits.MaxEntries)
		}
		outHdr := *hdr
		if err := tw.WriteHeader(&outHdr); err != nil {
			_ = tw.Close()
			return ScrubReport{}, err
		}
		if hdr.Typeflag == tar.TypeReg && hdr.Size > 0 {
			if report.ExpandedBytes+hdr.Size > limits.MaxExpandedBytes {
				_ = tw.Close()
				return ScrubReport{}, fmt.Errorf("%w: scrubbed expanded size exceeds %d bytes", ErrLimitExceeded, limits.MaxExpandedBytes)
			}
			n, err := copyWithContext(ctx, tw, io.LimitReader(tr, hdr.Size))
			if err != nil {
				_ = tw.Close()
				return ScrubReport{}, err
			}
			report.ExpandedBytes += n
		}
	}
	if err := tw.Close(); err != nil {
		return ScrubReport{}, err
	}
	slices.Sort(report.RemovedPaths)
	report.ArchiveSHA256 = "sha256:" + hex.EncodeToString(hasher.Sum(nil))
	report.ArchiveBytes = bw.written
	return report, nil
}

// FileManifestEntry describes one regular file inside a workspace tar archive.
type FileManifestEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// WorkspaceDiff describes deterministic file-level additions, modifications,
// and deletions between two workspace archives.
type WorkspaceDiff struct {
	Added    []string `json:"added"`
	Modified []string `json:"modified"`
	Deleted  []string `json:"deleted"`
}

// TarManifest reads a tar stream and returns a sorted list of regular files
// with per-file SHA-256 digests and sizes.
func TarManifest(ctx context.Context, src io.Reader, limits Limits) ([]FileManifestEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limits = limits.Normalized()
	tr := tar.NewReader(src)
	var (
		entries       []FileManifestEntry
		expandedBytes int64
		count         int
	)
	seenPaths := make(map[string]struct{})
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry for manifest: %w", err)
		}
		count++
		if count > limits.MaxEntries {
			return nil, fmt.Errorf("%w: manifest exceeds %d entries", ErrLimitExceeded, limits.MaxEntries)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if hdr.Size < 0 || hdr.Size > limits.MaxFileBytes || expandedBytes+hdr.Size > limits.MaxExpandedBytes {
			return nil, fmt.Errorf("%w: entry %q exceeds size limits", ErrLimitExceeded, hdr.Name)
		}
		cleanPath := strings.TrimPrefix(path.Clean(hdr.Name), "./")
		if _, dup := seenPaths[cleanPath]; dup {
			return nil, fmt.Errorf("%w: duplicate tar entry %q", ErrUnsafeArchive, cleanPath)
		}
		seenPaths[cleanPath] = struct{}{}
		h := sha256.New()
		n, err := copyWithContext(ctx, h, io.LimitReader(tr, hdr.Size))
		if err != nil {
			return nil, err
		}
		expandedBytes += n
		entries = append(entries, FileManifestEntry{
			Path:   cleanPath,
			Size:   n,
			SHA256: "sha256:" + hex.EncodeToString(h.Sum(nil)),
		})
	}
	slices.SortFunc(entries, func(a, b FileManifestEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	return entries, nil
}

// DiffManifests computes sorted added, modified, and deleted file paths
// comparing current against baseline.
func DiffManifests(baseline, current []FileManifestEntry) WorkspaceDiff {
	baseMap := make(map[string]FileManifestEntry, len(baseline))
	for _, e := range baseline {
		baseMap[e.Path] = e
	}
	curMap := make(map[string]FileManifestEntry, len(current))
	for _, e := range current {
		curMap[e.Path] = e
	}
	var diff WorkspaceDiff
	for p, cur := range curMap {
		base, ok := baseMap[p]
		if !ok {
			diff.Added = append(diff.Added, p)
		} else if base.SHA256 != cur.SHA256 || base.Size != cur.Size {
			diff.Modified = append(diff.Modified, p)
		}
	}
	for p := range baseMap {
		if _, ok := curMap[p]; !ok {
			diff.Deleted = append(diff.Deleted, p)
		}
	}
	slices.Sort(diff.Added)
	slices.Sort(diff.Modified)
	slices.Sort(diff.Deleted)
	return diff
}
