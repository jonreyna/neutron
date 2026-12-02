package filter_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/filter"
)

// TestCheckName verifies every Proton Drive cross-client filename rule and
// confirms agreement with cryptomodel.ValidateName.
func TestCheckName(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "empty", input: "", wantErr: true},
		{name: "dot", input: ".", wantErr: true},
		{name: "dotdot", input: "..", wantErr: true},
		{name: "255 ascii bytes", input: strings.Repeat("a", 255), wantErr: false},
		{name: "256 ascii bytes", input: strings.Repeat("a", 256), wantErr: true},
		{name: "255 utf8 bytes multibyte", input: strings.Repeat("é", 127) + "x", wantErr: false},
		{name: "256 utf8 bytes multibyte", input: strings.Repeat("é", 128), wantErr: true},
		{name: "leading space", input: " report.txt", wantErr: true},
		{name: "trailing space", input: "report.txt ", wantErr: true},
		{name: "trailing dot", input: "badname.", wantErr: true},
		{name: "leading dot hidden file", input: ".gitignore", wantErr: false},
		{name: "internal spaces and dots", input: "my archive.tar.gz", wantErr: false},
		{name: "slash", input: "a/b", wantErr: true},
		{name: "nul byte", input: "a\x00b", wantErr: true},
		{name: "invalid utf8", input: "bad\xffname", wantErr: true},
		{name: "control char LF", input: "line\nbreak", wantErr: true},
		{name: "control char TAB", input: "tab\tname", wantErr: true},
		{name: "control char DEL", input: "del\x7fname", wantErr: true},
		{name: "format RLO U+202E", input: "safe\u202etxt.exe", wantErr: true},
		{name: "format ZWSP U+200B", input: "zero\u200bwidth", wantErr: true},
		{name: "format BOM U+FEFF", input: "\ufeffreadme.md", wantErr: true},
		{name: "nbsp U+00A0", input: "non\u00a0breaking", wantErr: true},
		{name: "em space U+2003", input: "wide\u2003space", wantErr: true},
		{name: "ideographic space U+3000", input: "cjk\u3000space", wantErr: true},
		{name: "allowed punctuation", input: `a:b*c?d"e<f>g|h\i`, wantErr: false},
		{name: "printable unicode", input: "Ελλάδα_résumé_🚀.pdf", wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			err := filter.CheckName(tc.input)
			if tc.wantErr && !errors.Is(err, filter.ErrInvalidName) {
				t.Fatalf("CheckName(%q) = %v, want ErrInvalidName", tc.input, err)
			}

			if !tc.wantErr && err != nil {
				t.Fatalf("CheckName(%q) = %v, want nil", tc.input, err)
			}

			cryptoErr := cryptomodel.ValidateName(tc.input)
			if (err != nil) != (cryptoErr != nil) {
				t.Fatalf("CheckName(%q) err=%v disagrees with cryptomodel.ValidateName err=%v", tc.input, err, cryptoErr)
			}
		})
	}
}

// TestClassify covers regular files, folders, symlinks, FIFOs, sockets,
// devices, irregular files, invalid names, and mount crossings.
func TestClassify(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name       string
		in         filter.ClassifyInput
		wantKind   filter.EntryKind
		wantReason filter.SkipReason
	}{
		{
			name:     "regular file same dev",
			in:       filter.ClassifyInput{Name: "notes.md", Mode: 0o644, RootDev: 10, EntryDev: 10, HasDev: true},
			wantKind: filter.KindFile,
		},
		{
			name:     "directory same dev",
			in:       filter.ClassifyInput{Name: "docs", Mode: fs.ModeDir | 0o755, RootDev: 10, EntryDev: 10, HasDev: true},
			wantKind: filter.KindDir,
		},
		{
			name:       "symlink",
			in:         filter.ClassifyInput{Name: "link", Mode: fs.ModeSymlink | 0o777, RootDev: 10, EntryDev: 10, HasDev: true},
			wantKind:   filter.KindSkip,
			wantReason: filter.SkipSymlink,
		},
		{
			name:       "fifo",
			in:         filter.ClassifyInput{Name: "pipe", Mode: fs.ModeNamedPipe | 0o600, RootDev: 10, EntryDev: 10, HasDev: true},
			wantKind:   filter.KindSkip,
			wantReason: filter.SkipNamedPipe,
		},
		{
			name:       "unix socket",
			in:         filter.ClassifyInput{Name: "app.sock", Mode: fs.ModeSocket | 0o600, RootDev: 10, EntryDev: 10, HasDev: true},
			wantKind:   filter.KindSkip,
			wantReason: filter.SkipSocket,
		},
		{
			name:       "block device",
			in:         filter.ClassifyInput{Name: "sda", Mode: fs.ModeDevice | 0o600, RootDev: 10, EntryDev: 10, HasDev: true},
			wantKind:   filter.KindSkip,
			wantReason: filter.SkipDevice,
		},
		{
			name:       "char device",
			in:         filter.ClassifyInput{Name: "null", Mode: fs.ModeDevice | fs.ModeCharDevice | 0o666},
			wantKind:   filter.KindSkip,
			wantReason: filter.SkipDevice,
		},
		{
			name:       "irregular special",
			in:         filter.ClassifyInput{Name: "weird", Mode: fs.ModeIrregular},
			wantKind:   filter.KindSkip,
			wantReason: filter.SkipSpecial,
		},
		{
			name:       "invalid name",
			in:         filter.ClassifyInput{Name: "bad.", Mode: 0o644, RootDev: 10, EntryDev: 10, HasDev: true},
			wantKind:   filter.KindSkip,
			wantReason: filter.SkipInvalidName,
		},
		{
			name:       "mount crossing directory",
			in:         filter.ClassifyInput{Name: "mnt", Mode: fs.ModeDir | 0o755, RootDev: 10, EntryDev: 99, HasDev: true},
			wantKind:   filter.KindSkip,
			wantReason: filter.SkipMountPoint,
		},
		{
			name:       "mount crossing bind file",
			in:         filter.ClassifyInput{Name: "bind.txt", Mode: 0o644, RootDev: 10, EntryDev: 99, HasDev: true},
			wantKind:   filter.KindSkip,
			wantReason: filter.SkipMountPoint,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got := filter.Classify(tc.in)
			if got.Kind != tc.wantKind || got.Reason != tc.wantReason {
				t.Fatalf("Classify = (%v, %v), want (%v, %v)", got.Kind, got.Reason, tc.wantKind, tc.wantReason)
			}

			if tc.wantReason != filter.SkipNone && got.Reason.String() == "unknown" {
				t.Fatalf("SkipReason(%v).String() = unknown", got.Reason)
			}
		})
	}
}

// TestMatcherPatterns verifies *, **, trailing /, anchored /, comments, and
// invalid pattern rejection.
func TestMatcherPatterns(t *testing.T) {

	t.Parallel()

	patterns := []string{
		"# comment line",
		"",
		".cache/",
		"/.top-only/",
		"**/node_modules/",
		"go/pkg/mod/",
		".mozilla/firefox/*/cache2/",
		"a/**/b",
		"logs/**",
		"*.swp",
		"4913",
	}

	matcher, err := filter.NewMatcher(patterns)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	if matcher.Len() != 9 {
		t.Fatalf("Matcher.Len() = %d, want 9", matcher.Len())
	}

	tests := []struct {
		name    string
		path    string
		dir     bool
		wantHit bool
		wantPat string
	}{
		{name: "dir only matches dir", path: ".cache", dir: true, wantHit: true, wantPat: ".cache/"},
		{name: "dir only skips file", path: ".cache", dir: false, wantHit: false},
		{name: "nested single segment dir", path: "sub/.cache", dir: true, wantHit: true, wantPat: ".cache/"},
		{name: "leading slash anchored root", path: ".top-only", dir: true, wantHit: true, wantPat: "/.top-only/"},
		{name: "leading slash skips nested", path: "sub/.top-only", dir: true, wantHit: false},
		{name: "double star zero segs", path: "node_modules", dir: true, wantHit: true, wantPat: "**/node_modules/"},
		{name: "double star deep", path: "a/b/c/node_modules", dir: true, wantHit: true, wantPat: "**/node_modules/"},
		{name: "double star dir only skips file", path: "a/node_modules", dir: false, wantHit: false},
		{name: "multi seg anchored hit", path: "go/pkg/mod", dir: true, wantHit: true, wantPat: "go/pkg/mod/"},
		{name: "multi seg anchored miss nested", path: "src/go/pkg/mod", dir: true, wantHit: false},
		{name: "single star one seg hit", path: ".mozilla/firefox/abc.default/cache2", dir: true, wantHit: true, wantPat: ".mozilla/firefox/*/cache2/"},
		{name: "single star does not cross slash", path: ".mozilla/firefox/a/b/cache2", dir: true, wantHit: false},
		{name: "middle double star zero segs", path: "a/b", dir: false, wantHit: true, wantPat: "a/**/b"},
		{name: "middle double star many segs", path: "a/x/y/z/b", dir: false, wantHit: true, wantPat: "a/**/b"},
		{name: "trailing double star skips parent dir", path: "logs", dir: true, wantHit: false},
		{name: "trailing double star hits child", path: "logs/app.log", dir: false, wantHit: true, wantPat: "logs/**"},
		{name: "trailing double star hits deep child", path: "logs/2026/app.log", dir: false, wantHit: true, wantPat: "logs/**"},
		{name: "editor swap at depth", path: "src/pkg/main.go.swp", dir: false, wantHit: true, wantPat: "*.swp"},
		{name: "vim probe 4913", path: "src/4913", dir: false, wantHit: true, wantPat: "4913"},
		{name: "normal file allowed", path: "src/main.go", dir: false, wantHit: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			var (
				pat string
				hit bool
			)

			if tc.dir {
				pat, hit = matcher.MatchDir(tc.path)
			} else {
				pat, hit = matcher.MatchFile(tc.path)
			}

			if hit != tc.wantHit || pat != tc.wantPat {
				t.Fatalf("match(%q, dir=%v) = (%q, %v), want (%q, %v)", tc.path, tc.dir, pat, hit, tc.wantPat, tc.wantHit)
			}
		})
	}

	for _, bad := range []string{"/", "a//b", "[unclosed"} {
		if _, compileErr := filter.NewMatcher([]string{bad}); !errors.Is(compileErr, filter.ErrInvalidPattern) {
			t.Fatalf("NewMatcher(%q) err = %v, want ErrInvalidPattern", bad, compileErr)
		}
	}
}

// TestExcludesExampleAndWatchDefaults checks that excludes.example in the
// repository root and DefaultWatchExcludes compile and match expected paths.
func TestExcludesExampleAndWatchDefaults(t *testing.T) {

	t.Parallel()

	examplePath := filepath.Join("..", "..", "excludes.example")
	if _, err := os.Stat(examplePath); err != nil {
		t.Fatalf("stat excludes.example: %v", err)
	}

	patterns, err := filter.ParseExcludeFile(examplePath)
	if err != nil {
		t.Fatalf("ParseExcludeFile: %v", err)
	}

	m, err := filter.NewMatcher(patterns)
	if err != nil {
		t.Fatalf("NewMatcher(excludes.example): %v", err)
	}

	if _, ok := m.MatchDir(".mozilla/firefox/profile1/cache2"); !ok {
		t.Fatal("excludes.example did not match Firefox cache2")
	}

	if _, ok := m.MatchDir("projects/web/node_modules"); !ok {
		t.Fatal("excludes.example did not match nested node_modules")
	}

	if _, ok := m.MatchFile("work/.#draft.md"); !ok {
		t.Fatal("excludes.example did not match Emacs lockfile .#draft.md")
	}

	watchMatcher, err := filter.NewMatcher(filter.DefaultWatchExcludes())
	if err != nil {
		t.Fatalf("NewMatcher(DefaultWatchExcludes): %v", err)
	}

	for _, name := range []string{"a/b.swp", "a/b~", "a/.#b", "a/4913", "a/b.tmp"} {
		if _, ok := watchMatcher.MatchFile(name); !ok {
			t.Fatalf("DefaultWatchExcludes did not match %q", name)
		}
	}
}
