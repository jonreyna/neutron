package neutron

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// modulePath is the only module that may appear in the module graph.
const modulePath = "github.com/jonreyna/neutron"

// errForbiddenDirective reports a go.mod directive that adds a dependency.
var errForbiddenDirective = errors.New("forbidden directive")

// errGoSumExists reports a go.sum file, which only a dependency needs.
var errGoSumExists = errors.New("go sum exists")

// errOtherModules reports modules in the graph besides this one.
var errOtherModules = errors.New("other modules")

// TestNoDependencies enforces the rule that the module uses only the Go
// standard library: go.mod has no require or tool directive, there is no
// go.sum, and the module graph holds this module alone.
func TestNoDependencies(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name  string
		check func(ctx context.Context) error
	}{
		{name: "go.mod has no require or tool directive", check: checkGoModDirectives},
		{name: "go.sum does not exist", check: checkNoGoSum},
		{name: "the module graph holds only this module", check: checkModuleGraph},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if err := tc.check(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
}

// checkGoModDirectives reports the first require or tool directive in
// go.mod, in either the single-line or the block form.
func checkGoModDirectives(_ context.Context) error {

	data, err := os.ReadFile("go.mod")
	if err != nil {
		return fmt.Errorf("read go.mod: %w", err)
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for line := 1; scanner.Scan(); line++ {
		text, _, _ := strings.Cut(scanner.Text(), "//")

		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}

		switch directive := strings.TrimSuffix(fields[0], "("); directive {
		case "require", "tool":
			return fmt.Errorf("go.mod:%d: %w: %s", line, errForbiddenDirective, directive)
		default:
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan go.mod: %w", err)
	}

	return nil
}

// checkNoGoSum reports a go.sum file in the module root.
func checkNoGoSum(_ context.Context) error {

	_, err := os.Stat("go.sum")
	if err == nil {
		return errGoSumExists
	}

	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat go.sum: %w", err)
	}

	return nil
}

// checkModuleGraph runs go list -m all and reports any module besides
// [modulePath]. It sets GOWORK=off so a go.work file elsewhere can't add
// modules.
func checkModuleGraph(ctx context.Context) error {

	cmd := exec.CommandContext(ctx, "go", "list", "-m", "all")
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=readonly")

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("go list -m all: %w: %s", err, out)
	}

	if got := strings.TrimSpace(string(out)); got != modulePath {
		return fmt.Errorf("%w: go list -m all printed %q", errOtherModules, got)
	}

	return nil
}
