package walk

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/jonreyna/neutron/internal/filter"
)

// Scanner reads one local directory on demand, enforcing single-filesystem
// boundaries, symlink refusal, name rules, and exclude patterns. Scanner is
// safe for concurrent use once constructed.
type Scanner struct {
	// root is the cleaned absolute path of the sync root directory.
	root string
	// rootDev is the st_dev of root when hasRootDev is true.
	rootDev uint64
	// hasRootDev reports whether rootDev is valid.
	hasRootDev bool
	// excludes holds optional compiled exclude rules.
	excludes *filter.Matcher
	// deviceOf extracts st_dev for an entry.
	deviceOf func(relPath string, info fs.FileInfo) (uint64, bool)
}

// New constructs a [Scanner] rooted at directory root.
func New(root string, cfg *Config) (*Scanner, error) {

	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("%w: empty path", ErrInvalidRoot)
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRoot, err)
	}

	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRoot, err)
	}

	if !info.IsDir() {
		return nil, fmt.Errorf("%w: %s", ErrNotDirectory, absRoot)
	}

	var c Config
	if cfg != nil {
		c = *cfg
	}

	deviceOf := c.DeviceOf
	if deviceOf == nil {
		deviceOf = defaultDeviceOf
	}

	rootDev, hasRootDev := deviceOf("", info)

	return &Scanner{
		root:       absRoot,
		rootDev:    rootDev,
		hasRootDev: hasRootDev,
		excludes:   c.Excludes,
		deviceOf:   deviceOf,
	}, nil
}

// Root returns the cleaned absolute path of the scanner's root directory.
func (s *Scanner) Root() string { return s.root }

// RootDev returns the root directory's filesystem device ID (st_dev).
func (s *Scanner) RootDev() uint64 { return s.rootDev }

// ScanDir reads only the single directory at slash-separated relative path
// relDir (empty string or "." for root) and partitions its entries into
// accepted folders, accepted files, excluded items, and skipped items.
//
// Symlinks are never followed. Unreadable directories return an error
// wrapping [ErrUnreadable] and [fs.ErrPermission].
func (s *Scanner) ScanDir(relDir string) (DirResult, error) {

	normRel, err := normalizeRelDir(relDir)
	if err != nil {
		return DirResult{}, err
	}

	absDir := s.root
	if normRel != "" {
		absDir = filepath.Join(s.root, filepath.FromSlash(normRel))
		if checkErr := s.verifySubdir(normRel, absDir); checkErr != nil {
			return DirResult{}, checkErr
		}
	}

	dirEntries, err := os.ReadDir(absDir)
	if err != nil {
		return DirResult{}, classifyDirError(normRel, err)
	}

	res := DirResult{RelDir: normRel}
	for _, de := range dirEntries {
		s.classifyDirEntry(normRel, de, &res)
	}

	return res, nil
}

// verifySubdir confirms absDir is still a real directory (not a symlink) on
// the same filesystem before opening it.
func (s *Scanner) verifySubdir(relDir, absDir string) error {

	info, err := os.Lstat(absDir)
	if err != nil {
		return classifyDirError(relDir, err)
	}

	if !info.IsDir() {
		return fmt.Errorf("%w: %s", ErrNotDirectory, relDir)
	}

	if entryDev, ok := s.deviceOf(relDir, info); s.hasRootDev && ok && entryDev != s.rootDev {
		return fmt.Errorf("%w: %s crosses filesystem boundary", ErrUnreadable, relDir)
	}

	return nil
}

// classifyDirEntry evaluates one directory entry via Lstat, excludes, and
// [filter.Classify], appending it to the matching slice on res.
func (s *Scanner) classifyDirEntry(relDir string, de fs.DirEntry, res *DirResult) {

	name := de.Name()
	relPath := joinRelPath(relDir, name)

	info, err := de.Info()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return
		}

		res.Skipped = append(res.Skipped, SkippedEntry{
			Name:    name,
			RelPath: relPath,
			Reason:  filter.SkipUnreadable,
			Detail:  err.Error(),
		})

		return
	}

	if pat, excluded := s.matchExclude(relPath, info); excluded {
		res.Excluded = append(res.Excluded, ExcludedEntry{
			Name:    name,
			RelPath: relPath,
			IsDir:   info.IsDir(),
			Pattern: pat,
		})

		return
	}

	entryDev, hasEntryDev := s.deviceOf(relPath, info)
	cls := filter.Classify(filter.ClassifyInput{
		Name:     name,
		Mode:     info.Mode(),
		RootDev:  s.rootDev,
		EntryDev: entryDev,
		HasDev:   s.hasRootDev && hasEntryDev,
	})

	appendClassified(name, relPath, info, cls, res)
}

// matchExclude checks s.excludes using info.IsDir().
func (s *Scanner) matchExclude(relPath string, info fs.FileInfo) (string, bool) {

	if info.IsDir() {
		return s.excludes.MatchDir(relPath)
	}

	return s.excludes.MatchFile(relPath)
}

// appendClassified routes a classified entry into Dirs, Files, or Skipped.
func appendClassified(name, relPath string, info fs.FileInfo, cls filter.Classification, res *DirResult) {

	switch cls.Kind {
	case filter.KindDir:
		res.Dirs = append(res.Dirs, Entry{
			Name:    name,
			RelPath: relPath,
			Mode:    info.Mode(),
			ModTime: info.ModTime(),
		})
	case filter.KindFile:
		res.Files = append(res.Files, Entry{
			Name:    name,
			RelPath: relPath,
			Mode:    info.Mode(),
			Size:    info.Size(),
			ModTime: info.ModTime(),
		})
	case filter.KindSkip:
		res.Skipped = append(res.Skipped, SkippedEntry{
			Name:    name,
			RelPath: relPath,
			Reason:  cls.Reason,
			Detail:  cls.Detail,
		})
	default:
		res.Skipped = append(res.Skipped, SkippedEntry{
			Name:    name,
			RelPath: relPath,
			Reason:  filter.SkipSpecial,
			Detail:  cls.Detail,
		})
	}
}

// normalizeRelDir validates and normalizes a slash-separated relative
// directory path, rejecting absolute paths, NUL bytes, and traversal
// segments.
func normalizeRelDir(relDir string) (string, error) {

	if relDir == "" || relDir == "." {
		return "", nil
	}

	if strings.HasPrefix(relDir, "/") || strings.ContainsRune(relDir, 0) {
		return "", fmt.Errorf("%w: %q", ErrInvalidRelDir, relDir)
	}

	trimmed := strings.TrimRight(relDir, "/")
	if trimmed == "" || trimmed == "." {
		return "", nil
	}

	if err := validateRelDirSegments(relDir, trimmed); err != nil {
		return "", err
	}

	return trimmed, nil
}

// validateRelDirSegments rejects empty or dot traversal path segments.
func validateRelDirSegments(raw, trimmed string) error {

	for seg := range strings.SplitSeq(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: invalid segment %q in %q", ErrInvalidRelDir, seg, raw)
		}
	}

	return nil
}

// joinRelPath joins a normalized relative directory and a child entry name.
func joinRelPath(relDir, name string) string {

	if relDir == "" {
		return name
	}

	return relDir + "/" + name
}

// classifyDirError wraps permission errors with [ErrUnreadable] so callers
// can inspect both [ErrUnreadable] and [fs.ErrPermission].
func classifyDirError(relDir string, err error) error {

	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w: %s: %w", ErrUnreadable, relDir, err)
	}

	return fmt.Errorf("scan dir %q: %w", relDir, err)
}

// defaultDeviceOf extracts st_dev via [filter.DeviceID].
func defaultDeviceOf(_ string, info fs.FileInfo) (uint64, bool) {

	return filter.DeviceID(info)
}
