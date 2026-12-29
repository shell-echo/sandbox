package cmd

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

type initDirSpec struct {
	rel  string
	mode os.FileMode
}

type initFileSpec struct {
	name    string
	content string
	mode    os.FileMode
}

// Injectable *os.Root and file hooks for deterministic rollback and cleanup failure tests.
var (
	initRootMkdir  = func(r *os.Root, name string, mode os.FileMode) error { return r.Mkdir(name, mode) }
	initRootRename = func(r *os.Root, oldname, newname string) error { return r.Rename(oldname, newname) }
	initRootRemove = func(r *os.Root, name string) error { return r.Remove(name) }
	initRootOpen   = func(r *os.Root, name string) (*os.Root, error) { return r.OpenRoot(name) }
	initFinishFile = finishInitFile
	initCloseFile  = func(f *os.File) error { return f.Close() }
)

const (
	initDirSpecialMask = os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	initDirPermMask    = os.ModePerm | initDirSpecialMask
)

var (
	initProfile string
	initOutDir  string
	initForce   bool
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Generate starter config and secrets layout for quick onboarding",
	Long: `Generate a ready-to-use configuration profile:
  - dev          : Zero-dependency local development (/instances on 127.0.0.1:8080)
  - compose      : All-in-one Docker Compose starter (Coding + Browser + Desktop)
  - compact-prod : Compact production Product control-plane starter (Product + Postgres + Valkey; Provider/Gateway/Egress configured separately)
  - prod-coding  : Complete 4-role production Coding execution starter (Product v2 + Provider v2 coding_shell + isolated one-shot migration roles)`,
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runInit(initProfile, initOutDir, initForce, cmd.OutOrStdout())
	},
}

func init() {
	initCmd.Flags().StringVar(&initProfile, "profile", "dev", "configuration profile: dev, compose, compact-prod, or prod-coding")
	initCmd.Flags().StringVar(&initOutDir, "out", ".", "target directory for generated files")
	initCmd.Flags().BoolVar(&initForce, "force", false, "overwrite existing generated config and .env files")
	rootCmd.AddCommand(initCmd)
}

func runInit(profile, outDir string, force bool, out interface{ Write([]byte) (int, error) }) error {
	profile = strings.TrimSpace(strings.ToLower(profile))
	if profile == "prod-coding" {
		return runInitProdCoding(outDir, force, out)
	}
	target, err := resolveAndVerifyInitOutDir(outDir)
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	var configContent, envContent string
	switch profile {
	case "dev":
		configContent = devStarterConfig
		envContent = "# Local development environment\nSANDBOX_APPLICATION_MODE=development\n"
	case "compose":
		configContent = composeStarterConfig
		envContent = composeStarterEnv
	case "compact-prod":
		configContent = compactProdStarterConfig
		slashOut := filepath.ToSlash(target.cleanOut)
		envContent = fmt.Sprintf(
			compactProdStarterEnvTemplate,
			encodeComposeDotenvValue(slashOut+"/config.toml"),
			encodeComposeDotenvValue(slashOut+"/secrets"),
		)
	default:
		return fmt.Errorf("unsupported profile %q (expected dev, compose, compact-prod, or prod-coding)", profile)
	}

	dirs := []initDirSpec{{rel: "secrets", mode: 0o700}}
	files := []initFileSpec{
		{name: "config.toml", content: configContent, mode: 0o600},
		{name: ".env", content: envContent, mode: 0o600},
	}
	actualModes, err := writeInitBundleTarget(target, dirs, files, force)
	if err != nil {
		return err
	}

	cfgDisplay := shellQuotePath(filepath.Join(outDir, "config.toml"))
	envDisplay := shellQuotePath(filepath.Join(outDir, ".env"))
	_, _ = fmt.Fprintf(out, "Initialized sandbox profile %q in %s\n", profile, outDir)
	_, _ = fmt.Fprintf(out, "  - %s (mode 0600)\n", filepath.Join(outDir, "config.toml"))
	_, _ = fmt.Fprintf(out, "  - %s (mode 0600)\n", filepath.Join(outDir, ".env"))
	_, _ = fmt.Fprintf(out, "  - %s/ (mode %04o)\n", filepath.Join(outDir, "secrets"), actualModes["secrets"])
	_, _ = fmt.Fprintf(out, "\nNext steps:\n")
	switch profile {
	case "dev":
		_, _ = fmt.Fprintf(out, "  1. sandbox doctor --config %s\n", cfgDisplay)
		_, _ = fmt.Fprintf(out, "  2. sandbox serve --config %s\n", cfgDisplay)
	case "compose":
		_, _ = fmt.Fprintf(out, "  1. docker compose -f deploy/docker-compose.yml up -d\n")
		_, _ = fmt.Fprintf(out, "  2. curl http://127.0.0.1:8080/health\n")
	case "compact-prod":
		_, _ = fmt.Fprintf(out, "  1. Mount/provide the role material agent socket inside %s/ (mode 0700) and update placeholders in config.toml\n", filepath.Join(outDir, "secrets"))
		_, _ = fmt.Fprintf(out, "  2. sandbox doctor --config %s\n", cfgDisplay)
		_, _ = fmt.Fprintf(out, "  3. docker compose -f deploy/docker-compose.prod.yml --env-file %s up -d\n", envDisplay)
	}
	return nil
}

type resolvedInitTarget struct {
	cleanOut       string
	anchorPath     string      // deepest already-existing verified non-symlink directory
	anchorRoot     *os.Root    // already-open kernel FD bound during single-pass ancestor walk
	anchorInfo     os.FileInfo // exact FileInfo verified at walk time
	missingRelSegs []string    // relative path segments beneath anchorRoot to create (e.g. ["a", "a/b"])
}

func (t *resolvedInitTarget) Close() error {
	if t == nil || t.anchorRoot == nil {
		return nil
	}
	r := t.anchorRoot
	t.anchorRoot = nil
	return r.Close()
}

// resolveAndVerifyInitOutDir normalizes outDir to a clean absolute path,
// rejects invalid UTF-8 or any Unicode control character (C0, DEL, C1), and
// walks downward from "/" via *os.Root component-by-component to validate AND
// open the deepest already-existing non-symlink ancestor directory in a single
// FD-bound pass (permitting only macOS OS root aliases /tmp, /var, /etc ->
// /private/*). Zero separate second-phase absolute-path open occurs later.
func resolveAndVerifyInitOutDir(outDir string) (*resolvedInitTarget, error) {
	if err := validateInitPathSafe(outDir); err != nil {
		return nil, err
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return nil, fmt.Errorf("resolve output directory: %w", err)
	}
	cleanOut := filepath.Clean(absOut)
	if err := validateInitPathSafe(cleanOut); err != nil {
		return nil, err
	}

	slash := filepath.ToSlash(cleanOut)
	rawParts := strings.Split(strings.TrimPrefix(slash, "/"), "/")
	var parts []string
	for _, p := range rawParts {
		if p != "" {
			parts = append(parts, p)
		}
	}

	curRoot, err := os.OpenRoot("/")
	if err != nil {
		return nil, fmt.Errorf("open filesystem root: %w", err)
	}
	closeCur := func() {
		if curRoot != nil {
			_ = curRoot.Close()
			curRoot = nil
		}
	}
	curInfo, err := curRoot.Stat(".")
	if err != nil {
		closeCur()
		return nil, fmt.Errorf("stat filesystem root: %w", err)
	}
	curPath := "/"
	missingIdx := len(parts)

	for i, part := range parts {
		// On macOS, top-level /tmp, /var, /etc are OS root symlinks into /private/*.
		// Verify the exact link target and step through /private/<part> via *os.Root.
		if i == 0 && runtime.GOOS == "darwin" && (part == "tmp" || part == "var" || part == "etc") {
			info, lErr := curRoot.Lstat(part)
			if lErr != nil {
				closeCur()
				return nil, fmt.Errorf("validate output directory /%s: %w", part, lErr)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				linkTarget, rErr := curRoot.Readlink(part)
				if rErr != nil || (linkTarget != "private/"+part && linkTarget != "/private/"+part) {
					closeCur()
					return nil, fmt.Errorf("output directory ancestor /%s traverses an unexpected symlink", part)
				}
				privInfo, pErr := curRoot.Lstat("private")
				if pErr != nil || privInfo.Mode()&os.ModeSymlink != 0 || !privInfo.IsDir() {
					closeCur()
					return nil, fmt.Errorf("output directory ancestor /private is invalid")
				}
				privRoot, oErr := initRootOpen(curRoot, "private")
				if oErr != nil {
					closeCur()
					return nil, fmt.Errorf("open /private: %w", oErr)
				}
				privStat, sErr := privRoot.Stat(".")
				if sErr != nil || !os.SameFile(privInfo, privStat) {
					_ = privRoot.Close()
					closeCur()
					return nil, fmt.Errorf("directory /private changed unexpectedly while opening")
				}
				nextInfo, nErr := privRoot.Lstat(part)
				if nErr != nil || nextInfo.Mode()&os.ModeSymlink != 0 || !nextInfo.IsDir() {
					_ = privRoot.Close()
					closeCur()
					return nil, fmt.Errorf("output directory ancestor /private/%s is invalid", part)
				}
				nextRoot, oErr := initRootOpen(privRoot, part)
				_ = privRoot.Close()
				if oErr != nil {
					closeCur()
					return nil, fmt.Errorf("open /private/%s: %w", part, oErr)
				}
				nextStat, sErr := nextRoot.Stat(".")
				if sErr != nil || !os.SameFile(nextInfo, nextStat) {
					_ = nextRoot.Close()
					closeCur()
					return nil, fmt.Errorf("directory /private/%s changed unexpectedly while opening", part)
				}
				_ = curRoot.Close()
				curRoot = nextRoot
				curInfo = nextStat
				curPath = "/private/" + part
				continue
			}
		}

		info, lErr := curRoot.Lstat(part)
		if errors.Is(lErr, os.ErrNotExist) {
			missingIdx = i
			break
		}
		if lErr != nil {
			closeCur()
			return nil, fmt.Errorf("validate output directory %s: %w", filepath.Join(curPath, part), lErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			closeCur()
			return nil, fmt.Errorf("output directory path %s must not be a symlink", filepath.Join(curPath, part))
		}
		if !info.IsDir() {
			closeCur()
			return nil, fmt.Errorf("output directory path %s exists and is not a directory", filepath.Join(curPath, part))
		}
		nextRoot, oErr := initRootOpen(curRoot, part)
		if oErr != nil {
			closeCur()
			return nil, fmt.Errorf("open output directory ancestor %s: %w", filepath.Join(curPath, part), oErr)
		}
		nextStat, sErr := nextRoot.Stat(".")
		if sErr != nil || !os.SameFile(info, nextStat) {
			_ = nextRoot.Close()
			closeCur()
			return nil, fmt.Errorf("output directory ancestor %s changed unexpectedly while opening", filepath.Join(curPath, part))
		}
		_ = curRoot.Close()
		curRoot = nextRoot
		curInfo = nextStat
		curPath = filepath.Join(curPath, part)
	}

	var missingRelSegs []string
	cur := ""
	for i := missingIdx; i < len(parts); i++ {
		if cur == "" {
			cur = parts[i]
		} else {
			cur = cur + "/" + parts[i]
		}
		missingRelSegs = append(missingRelSegs, cur)
	}
	return &resolvedInitTarget{
		cleanOut:       cleanOut,
		anchorPath:     curPath,
		anchorRoot:     curRoot,
		anchorInfo:     curInfo,
		missingRelSegs: missingRelSegs,
	}, nil
}

func validateInitPathSafe(path string) error {
	if path == "" || !utf8.ValidString(path) {
		return errors.New("output path must be non-empty valid UTF-8")
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return fmt.Errorf("output path contains unsupported control character U+%04X", r)
		}
	}
	return nil
}

// shellQuotePath single-quotes paths containing spaces, '$', or shell
// metacharacters so copy-pasted next-step commands remain safe.
func shellQuotePath(path string) string {
	if path == "" {
		return "''"
	}
	safe := true
	for _, r := range path {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '/' || r == '.' || r == '-' || r == '_' || r == '+' || r == ':' || r == '@') {
			safe = false
			break
		}
	}
	if safe {
		return path
	}
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

type initDirModeBackup struct {
	rel  string
	mode os.FileMode
}

type initFileBackup struct {
	dstName    string
	backupName string
}

// writeInitBundle resolves outDir, opens its FD-bound anchor, and delegates to writeInitBundleTarget.
func writeInitBundle(outDir string, dirs []initDirSpec, files []initFileSpec, force bool) (map[string]os.FileMode, error) {
	target, err := resolveAndVerifyInitOutDir(outDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = target.Close() }()
	return writeInitBundleTarget(target, dirs, files, force)
}

// writeInitBundleTarget uses the already-open, already-verified anchorRoot FD
// from target (never re-opening anchorPath by string), creates any missing
// output directory segments strictly through anchorRoot, opens outRoot via
// anchorRoot.OpenRoot, pre-checks all targets, tightens (never widens)
// pre-existing directory modes (preserving full special permission bits on
// rollback), writes files with O_EXCL or staged backup+replace with full
// error-reporting rollback through the pinned FDs, and returns the actual
// resulting modes of each requested subdirectory.
func writeInitBundleTarget(target *resolvedInitTarget, dirs []initDirSpec, files []initFileSpec, force bool) (map[string]os.FileMode, error) {
	if target == nil || target.anchorRoot == nil || target.anchorInfo == nil {
		return nil, errors.New("resolved init target anchor FD is unavailable")
	}
	outDir := target.cleanOut
	anchorRoot := target.anchorRoot
	anchorStat, err := anchorRoot.Stat(".")
	if err != nil || !os.SameFile(target.anchorInfo, anchorStat) {
		if err == nil {
			err = fmt.Errorf("anchor directory %s identity mismatch", target.anchorPath)
		}
		return nil, err
	}

	var createdAncestors []string
	var createdSubdirs []string
	var modeBackups []initDirModeBackup
	var outRoot *os.Root
	ownOutRoot := false

	rollbackDirs := func() []error {
		var errs []error
		if outRoot != nil {
			for i := len(modeBackups) - 1; i >= 0; i-- {
				if chErr := outRoot.Chmod(modeBackups[i].rel, modeBackups[i].mode); chErr != nil {
					errs = append(errs, fmt.Errorf("restore mode %04o on %s: %w", modeBackups[i].mode, filepath.Join(outDir, modeBackups[i].rel), chErr))
				}
			}
			for i := len(createdSubdirs) - 1; i >= 0; i-- {
				if rmErr := initRootRemove(outRoot, createdSubdirs[i]); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					errs = append(errs, fmt.Errorf("remove created directory %s: %w", filepath.Join(outDir, createdSubdirs[i]), rmErr))
				}
			}
			if ownOutRoot {
				if closeErr := outRoot.Close(); closeErr != nil {
					errs = append(errs, fmt.Errorf("close output root: %w", closeErr))
				}
			}
			outRoot = nil
		}
		for i := len(createdAncestors) - 1; i >= 0; i-- {
			if rmErr := initRootRemove(anchorRoot, createdAncestors[i]); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove created directory %s: %w", filepath.Join(target.anchorPath, createdAncestors[i]), rmErr))
			}
		}
		return errs
	}

	if len(target.missingRelSegs) == 0 {
		outRoot = anchorRoot
		ownOutRoot = false
	} else {
		for _, seg := range target.missingRelSegs {
			if mkErr := initRootMkdir(anchorRoot, seg, 0o755); mkErr != nil {
				rbErrs := rollbackDirs()
				return nil, errors.Join(append([]error{fmt.Errorf("prepare output directory %s: %w", filepath.Join(target.anchorPath, seg), mkErr)}, rbErrs...)...)
			}
			createdAncestors = append(createdAncestors, seg)
			info, lErr := verifyRootDirTarget(anchorRoot, seg)
			if lErr != nil || info == nil {
				if lErr == nil {
					lErr = fmt.Errorf("directory %s disappeared after creation", filepath.Join(target.anchorPath, seg))
				}
				rbErrs := rollbackDirs()
				return nil, errors.Join(append([]error{lErr}, rbErrs...)...)
			}
		}
		relOut := target.missingRelSegs[len(target.missingRelSegs)-1]
		leafInfo, lErr := verifyRootDirTarget(anchorRoot, relOut)
		if lErr != nil || leafInfo == nil {
			if lErr == nil {
				lErr = fmt.Errorf("output directory %s disappeared before opening", outDir)
			}
			rbErrs := rollbackDirs()
			return nil, errors.Join(append([]error{lErr}, rbErrs...)...)
		}
		opened, openErr := initRootOpen(anchorRoot, relOut)
		if openErr != nil {
			rbErrs := rollbackDirs()
			return nil, errors.Join(append([]error{fmt.Errorf("open output directory %s: %w", outDir, openErr)}, rbErrs...)...)
		}
		outRoot = opened
		ownOutRoot = true
		defer func() {
			if ownOutRoot && outRoot != nil {
				_ = outRoot.Close()
			}
		}()
		openedStat, statErr := outRoot.Stat(".")
		if statErr != nil || !os.SameFile(leafInfo, openedStat) {
			if statErr == nil {
				statErr = fmt.Errorf("output directory %s changed unexpectedly while opening", outDir)
			}
			rbErrs := rollbackDirs()
			return nil, errors.Join(append([]error{statErr}, rbErrs...)...)
		}
	}

	// Pre-check EVERY target inside the live FD-pinned outRoot before mutating any subdir or file.
	for _, d := range dirs {
		if _, err := verifyRootDirTarget(outRoot, d.rel); err != nil {
			rbErrs := rollbackDirs()
			return nil, errors.Join(append([]error{fmt.Errorf("validate directory %s: %w", filepath.Join(outDir, d.rel), err)}, rbErrs...)...)
		}
	}
	for _, f := range files {
		if err := verifyRootFileTarget(outRoot, f.name, force); err != nil {
			rbErrs := rollbackDirs()
			return nil, errors.Join(append([]error{err}, rbErrs...)...)
		}
	}

	actualModes := make(map[string]os.FileMode, len(dirs))
	for _, d := range dirs {
		subCreated, finalMode, subErr := ensureRootSubdir(outRoot, d.rel, d.mode, &modeBackups)
		// Register created subdirectories BEFORE inspecting subErr so partial creations roll back.
		createdSubdirs = append(createdSubdirs, subCreated...)
		if subErr != nil {
			rbErrs := rollbackDirs()
			return nil, errors.Join(append([]error{fmt.Errorf("prepare directory %s: %w", filepath.Join(outDir, d.rel), subErr)}, rbErrs...)...)
		}
		actualModes[d.rel] = finalMode
	}

	if !force {
		createdFiles := make([]string, 0, len(files))
		for _, f := range files {
			if err := writeRootFileExclusive(outRoot, outDir, f.name, []byte(f.content), f.mode); err != nil {
				errs := []error{err}
				for i := len(createdFiles) - 1; i >= 0; i-- {
					if rmErr := initRootRemove(outRoot, createdFiles[i]); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
						errs = append(errs, fmt.Errorf("remove %s during rollback: %w", filepath.Join(outDir, createdFiles[i]), rmErr))
					}
				}
				errs = append(errs, rollbackDirs()...)
				return nil, errors.Join(errs...)
			}
			createdFiles = append(createdFiles, f.name)
		}
		return actualModes, nil
	}

	// Force mode: stage all files via outRoot FD, back up existing targets via outRoot FD,
	// place all staged files via outRoot FD, and report any rollback/cleanup failures
	// while preserving any backup that could not be restored.
	type stagedFile struct {
		tmpName string
		dstName string
	}
	staged := make([]stagedFile, 0, len(files))
	cleanupStaged := func(from int) []error {
		var errs []error
		for i := from; i < len(staged); i++ {
			if rmErr := initRootRemove(outRoot, staged[i].tmpName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove staged file %s: %w", filepath.Join(outDir, staged[i].tmpName), rmErr))
			}
		}
		return errs
	}

	for _, f := range files {
		tmpName, err := createRootTempFile(outRoot, outDir, ".sandbox-init-", []byte(f.content), f.mode)
		if err != nil {
			errs := append([]error{err}, cleanupStaged(0)...)
			errs = append(errs, rollbackDirs()...)
			return nil, errors.Join(errs...)
		}
		staged = append(staged, stagedFile{tmpName: tmpName, dstName: f.name})
	}

	for _, s := range staged {
		if err := verifyRootFileTarget(outRoot, s.dstName, true); err != nil {
			errs := append([]error{err}, cleanupStaged(0)...)
			errs = append(errs, rollbackDirs()...)
			return nil, errors.Join(errs...)
		}
	}

	// Phase 1: move existing targets aside to unique sibling backups inside outRoot.
	backups := make([]initFileBackup, 0, len(staged))
	restoreBackups := func() []error {
		var errs []error
		for i := len(backups) - 1; i >= 0; i-- {
			b := backups[i]
			if rErr := initRootRename(outRoot, b.backupName, b.dstName); rErr != nil {
				// Preserve unrecoverable backup and surface its exact path to caller.
				errs = append(errs, fmt.Errorf("rollback failed for %s (original preserved at %s): %w",
					filepath.Join(outDir, b.dstName), filepath.Join(outDir, b.backupName), rErr))
			}
		}
		return errs
	}

	for _, s := range staged {
		_, lstatErr := outRoot.Lstat(s.dstName)
		if errors.Is(lstatErr, os.ErrNotExist) {
			continue
		}
		if lstatErr != nil {
			errs := []error{fmt.Errorf("inspect %s before replace: %w", filepath.Join(outDir, s.dstName), lstatErr)}
			errs = append(errs, restoreBackups()...)
			errs = append(errs, cleanupStaged(0)...)
			errs = append(errs, rollbackDirs()...)
			return nil, errors.Join(errs...)
		}
		bakName, err := reserveRootBackupName(outRoot, outDir)
		if err != nil {
			errs := []error{err}
			errs = append(errs, restoreBackups()...)
			errs = append(errs, cleanupStaged(0)...)
			errs = append(errs, rollbackDirs()...)
			return nil, errors.Join(errs...)
		}
		if err := initRootRename(outRoot, s.dstName, bakName); err != nil {
			errs := []error{fmt.Errorf("backup %s: %w", filepath.Join(outDir, s.dstName), err)}
			if rmErr := initRootRemove(outRoot, bakName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove unused backup slot %s: %w", filepath.Join(outDir, bakName), rmErr))
			}
			errs = append(errs, restoreBackups()...)
			errs = append(errs, cleanupStaged(0)...)
			errs = append(errs, rollbackDirs()...)
			return nil, errors.Join(errs...)
		}
		backups = append(backups, initFileBackup{dstName: s.dstName, backupName: bakName})
	}

	// Phase 2: move staged temp files into final destinations inside outRoot.
	placed := make([]string, 0, len(staged))
	for i, s := range staged {
		if err := initRootRename(outRoot, s.tmpName, s.dstName); err != nil {
			errs := []error{fmt.Errorf("replace %s: %w", filepath.Join(outDir, s.dstName), err)}
			errs = append(errs, cleanupStaged(i)...)
			for j := len(placed) - 1; j >= 0; j-- {
				if rmErr := initRootRemove(outRoot, placed[j]); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					errs = append(errs, fmt.Errorf("remove newly placed %s during rollback: %w", filepath.Join(outDir, placed[j]), rmErr))
				}
			}
			errs = append(errs, restoreBackups()...)
			errs = append(errs, rollbackDirs()...)
			return nil, errors.Join(errs...)
		}
		placed = append(placed, s.dstName)
	}

	// Phase 3: all files committed cleanly; remove sibling backups.
	var cleanupErrs []error
	for _, b := range backups {
		if rmErr := initRootRemove(outRoot, b.backupName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("cleanup backup %s: %w", filepath.Join(outDir, b.backupName), rmErr))
		}
	}
	if len(cleanupErrs) > 0 {
		return actualModes, errors.Join(cleanupErrs...)
	}
	return actualModes, nil
}

func ensureRootSubdir(root *os.Root, rel string, mode os.FileMode, modeBackups *[]initDirModeBackup) ([]string, os.FileMode, error) {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(rel)), "/")
	var created []string
	var cur string
	var finalInfo os.FileInfo
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return created, 0, fmt.Errorf("invalid relative directory %q", rel)
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		isLeaf := i == len(parts)-1
		info, err := root.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			createMode := os.FileMode(0o755)
			if isLeaf {
				createMode = mode
			}
			if mkErr := initRootMkdir(root, cur, createMode); mkErr != nil {
				return created, 0, mkErr
			}
			created = append(created, cur)
			createdInfo, lErr := verifyRootDirTarget(root, cur)
			if lErr != nil || createdInfo == nil {
				if lErr == nil {
					lErr = fmt.Errorf("directory %s disappeared after creation", cur)
				}
				return created, 0, lErr
			}
			if isLeaf && createdInfo.Mode().Perm() != mode {
				if chErr := root.Chmod(cur, mode); chErr != nil {
					return created, 0, chErr
				}
				afterInfo, aErr := verifyRootDirTarget(root, cur)
				if aErr != nil || afterInfo == nil || !os.SameFile(createdInfo, afterInfo) {
					if aErr == nil {
						aErr = fmt.Errorf("directory %s changed unexpectedly during chmod", cur)
					}
					return created, 0, aErr
				}
				createdInfo = afterInfo
			}
			finalInfo = createdInfo
			continue
		}
		if err != nil {
			return created, 0, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return created, 0, fmt.Errorf("%s must be a non-symlink directory", cur)
		}
		if isLeaf {
			existingMode := info.Mode() & initDirPermMask
			tightened := (existingMode & initDirSpecialMask) | (existingMode.Perm() & mode)
			if tightened != existingMode {
				if chErr := root.Chmod(cur, tightened); chErr != nil {
					return created, 0, chErr
				}
				*modeBackups = append(*modeBackups, initDirModeBackup{rel: cur, mode: existingMode})
				afterInfo, aErr := verifyRootDirTarget(root, cur)
				if aErr != nil || afterInfo == nil || !os.SameFile(info, afterInfo) {
					if aErr == nil {
						aErr = fmt.Errorf("directory %s changed unexpectedly during chmod", cur)
					}
					return created, 0, aErr
				}
				info = afterInfo
			}
		}
		finalInfo = info
	}
	if finalInfo == nil {
		return created, 0, fmt.Errorf("directory %s could not be verified", rel)
	}
	return created, finalInfo.Mode().Perm(), nil
}

func verifyRootDirTarget(root *os.Root, rel string) (os.FileInfo, error) {
	info, err := root.Lstat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s must not be a symlink", rel)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s exists and is not a directory", rel)
	}
	return info, nil
}

func verifyRootFileTarget(root *os.Root, name string, force bool) error {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", name)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s exists and is not a regular file", name)
	}
	if !force {
		return fmt.Errorf("%s already exists (re-run with --force to overwrite)", name)
	}
	return nil
}

func randomInitSuffix() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func reserveRootBackupName(root *os.Root, outDir string) (string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		suffix, err := randomInitSuffix()
		if err != nil {
			return "", fmt.Errorf("generate backup name: %w", err)
		}
		name := ".sandbox-init-bak-" + suffix
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("reserve backup slot %s: %w", filepath.Join(outDir, name), err)
		}
		if closeErr := initCloseFile(f); closeErr != nil {
			rmErr := initRootRemove(root, name)
			if rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return "", errors.Join(
					fmt.Errorf("close backup slot %s: %w", filepath.Join(outDir, name), closeErr),
					fmt.Errorf("remove unused backup slot %s: %w", filepath.Join(outDir, name), rmErr),
				)
			}
			return "", fmt.Errorf("close backup slot %s: %w", filepath.Join(outDir, name), closeErr)
		}
		return name, nil
	}
	return "", errors.New("exhausted backup filename attempts")
}

func writeRootFileExclusive(root *os.Root, outDir, name string, data []byte, mode os.FileMode) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists (re-run with --force to overwrite)", filepath.Join(outDir, name))
		}
		return fmt.Errorf("create %s: %w", filepath.Join(outDir, name), err)
	}
	if err := initFinishFile(f, filepath.Join(outDir, name), data, mode); err != nil {
		if rmErr := initRootRemove(root, name); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return errors.Join(err, fmt.Errorf("remove incomplete file %s: %w", filepath.Join(outDir, name), rmErr))
		}
		return err
	}
	return nil
}

func createRootTempFile(root *os.Root, outDir, prefix string, data []byte, mode os.FileMode) (string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		suffix, err := randomInitSuffix()
		if err != nil {
			return "", fmt.Errorf("generate temp name: %w", err)
		}
		tmpName := prefix + suffix
		f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("stage file %s: %w", filepath.Join(outDir, tmpName), err)
		}
		if err := initFinishFile(f, filepath.Join(outDir, tmpName), data, mode); err != nil {
			if rmErr := initRootRemove(root, tmpName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return "", errors.Join(err, fmt.Errorf("remove incomplete staged file %s: %w", filepath.Join(outDir, tmpName), rmErr))
			}
			return "", err
		}
		return tmpName, nil
	}
	return "", errors.New("exhausted staged temp filename attempts")
}

func finishInitFile(f *os.File, path string, data []byte, mode os.FileMode) error {
	if err := f.Chmod(mode); err != nil {
		return joinCloseError(fmt.Errorf("chmod %s: %w", path, err), initCloseFile(f), path)
	}
	if _, err := f.Write(data); err != nil {
		return joinCloseError(fmt.Errorf("write %s: %w", path, err), initCloseFile(f), path)
	}
	if err := f.Sync(); err != nil {
		return joinCloseError(fmt.Errorf("sync %s: %w", path, err), initCloseFile(f), path)
	}
	if err := initCloseFile(f); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

func joinCloseError(primary, closeErr error, path string) error {
	if closeErr != nil {
		return errors.Join(primary, fmt.Errorf("close %s: %w", path, closeErr))
	}
	return primary
}

// encodeComposeDotenvValue encodes a literal value for Docker Compose .env files
// so paths containing '$', whitespace, quotes, backslashes, or '#' are preserved
// literally without Compose environment variable interpolation.
func encodeComposeDotenvValue(value string) string {
	if !strings.ContainsAny(value, " \t\r\n'\"\\#$") {
		return value
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '$':
			b.WriteString("$$")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

const devStarterConfig = `[application]
name = "sandbox"
mode = "development"

[server.api]
host = "127.0.0.1"
port = 8080

[deployment]
mode = "compact"

[deployment.warm_pool]
enabled = false
coding_min_ready = 0
coding_max_idle = 4
idle_max_age_seconds = 600

[logger]
level = "info"
`

const composeStarterConfig = `[application]
name = "sandbox"
mode = "development"

[server.api]
host = "0.0.0.0"
port = 8080

[deployment]
mode = "compact"

[deployment.warm_pool]
enabled = true
coding_min_ready = 2
coding_max_idle = 4
browser_min_ready = 1
browser_max_idle = 2
idle_max_age_seconds = 600

[logger]
level = "info"
`

const composeStarterEnv = `# Docker Compose local all-in-one defaults
SANDBOX_PORT=8080
POSTGRES_DB=sandbox
POSTGRES_USER=sandbox
POSTGRES_PASSWORD=change-me-local-dev
MINIO_ROOT_USER=sandboxadmin
MINIO_ROOT_PASSWORD=change-me-local-dev
`

const compactProdStarterConfig = `[application]
name = "sandbox"
mode = "production"

[deployment]
mode = "compact"

[deployment.warm_pool]
enabled = true
coding_min_ready = 2
coding_max_idle = 8
browser_min_ready = 1
browser_max_idle = 4
desktop_min_ready = 0
desktop_max_idle = 2
idle_max_age_seconds = 600

[product_process]
schema_version = "sandbox.product-process.v2"
enabled = true
deployment_level = "production"

[product_process.api]
host = "0.0.0.0"
port = 8443

[product_process.tls]
certificate_binding_id = "product-tls-certificate"
private_key_binding_id = "product-tls-private-key"
expected_server_name = "product.example.internal"

[product_process.postgres]
runtime_dsn_binding_id = "product-runtime-dsn"
runtime_role = "product_runtime"
startup_timeout_seconds = 10
operation_timeout_seconds = 5
max_connections = 12
min_connections = 2

[product_process.identity]
issuer = "https://identity.example.internal"
audience = "urn:shell-echo:sandbox:product-api:production"
key_ring_binding_id = "product-identity-key-ring"
clock_skew_seconds = 30
max_token_lifetime_seconds = 900

[product_process.materials.provider]
type = "unix-workload-material.v1"
alias = "role-material-agent"
socket_path = "/run/sandbox/secrets/material-agent.sock"
expected_uid = 1000
expected_gid = 1000
operation_timeout_seconds = 3
cache_seconds = 30

[[product_process.materials.bindings]]
id = "product-tls-certificate"
provider = "role-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/product-tls-certificate","version":"v1","key_id":"","purpose":"tls_certificate","tenant_id":"_system","role":"product"}'

[[product_process.materials.bindings]]
id = "product-tls-private-key"
provider = "role-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/product-tls-private-key","version":"v1","key_id":"","purpose":"tls_private_key","tenant_id":"_system","role":"product"}'

[[product_process.materials.bindings]]
id = "product-runtime-dsn"
provider = "role-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/product-runtime-dsn","version":"v1","key_id":"","purpose":"postgres_runtime_dsn","tenant_id":"_system","role":"product"}'

[[product_process.materials.bindings]]
id = "product-identity-key-ring"
provider = "role-material-agent"
document = '{"schema":"sandbox.secret-binding.v1","kind":"secret","reference":"secret://vault/kv/product-identity-key-ring","version":"v1","key_id":"","purpose":"identity_key_ring","tenant_id":"_system","role":"product"}'

[logger]
level = "info"
`

const compactProdStarterEnvTemplate = `# Compact production profile environment template
# Fill in required values before starting deploy/docker-compose.prod.yml
SANDBOX_IMAGE=ghcr.io/shell-echo/sandbox@sha256:2021404844aee0a234c071bd0b9379b74b1aa1b1f239bedb00cd60650b5e8ab1
SANDBOX_CONFIG_FILE=%s
SANDBOX_SECRETS_DIR=%s
POSTGRES_DB=sandbox
POSTGRES_USER=sandbox
POSTGRES_PASSWORD=replace-with-strong-password
`
