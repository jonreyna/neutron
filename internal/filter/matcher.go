package filter

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// Matcher evaluates compiled exclude patterns against slash-separated paths
// relative to the sync root. A nil Matcher excludes nothing.
type Matcher struct {
	// patterns holds compiled exclude rules in input order.
	patterns []pattern
}

// DefaultWatchExcludes returns the default editor temporary file patterns
// excluded by watch mode.
func DefaultWatchExcludes() []string {

	return []string{
		"*.swp",
		"*~",
		".#*",
		"4913",
		"*.tmp",
	}
}

// NewMatcher compiles patterns into a [Matcher]. Blank lines and comment
// lines starting with '#' are ignored; invalid glob syntax returns
// [ErrInvalidPattern].
func NewMatcher(patterns []string) (*Matcher, error) {

	compiled := make([]pattern, 0, len(patterns))
	for _, raw := range patterns {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		p, err := compilePattern(trimmed)
		if err != nil {
			return nil, err
		}

		compiled = append(compiled, p)
	}

	return &Matcher{patterns: compiled}, nil
}

// ParseExcludeReader reads non-empty, non-comment exclude patterns from r.
func ParseExcludeReader(r io.Reader) ([]string, error) {

	var patterns []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		patterns = append(patterns, trimmed)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read exclude patterns: %w", err)
	}

	return patterns, nil
}

// ParseExcludeFile reads exclude patterns from the file at path.
func ParseExcludeFile(path string) ([]string, error) {

	//nolint:gosec // G304: caller explicitly passes user-selected exclude file path
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open exclude file %s: %w", path, err)
	}

	patterns, readErr := ParseExcludeReader(f)
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}

	if closeErr != nil {
		return nil, fmt.Errorf("close exclude file %s: %w", path, closeErr)
	}

	return patterns, nil
}

// MatchDir reports whether the directory at slash-separated relative path
// relPath matches an exclude rule, returning the first matching pattern.
func (m *Matcher) MatchDir(relPath string) (string, bool) {

	return m.matchPath(relPath, KindDir)
}

// MatchFile reports whether the non-directory entry at slash-separated
// relative path relPath matches an exclude rule, returning the first
// matching pattern.
func (m *Matcher) MatchFile(relPath string) (string, bool) {

	return m.matchPath(relPath, KindFile)
}

// Len returns the number of compiled exclude rules in m.
func (m *Matcher) Len() int {

	if m == nil {
		return 0
	}

	return len(m.patterns)
}

// matchPath splits relPath into segments and checks each compiled rule.
func (m *Matcher) matchPath(relPath string, kind EntryKind) (string, bool) {

	if m == nil || len(m.patterns) == 0 {
		return "", false
	}

	cleaned := strings.Trim(relPath, "/")
	if cleaned == "" || cleaned == "." {
		return "", false
	}

	segs := strings.Split(cleaned, "/")
	for i := range m.patterns {
		if m.patterns[i].match(segs, kind) {
			return m.patterns[i].raw, true
		}
	}

	return "", false
}
