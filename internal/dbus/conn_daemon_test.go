package dbus_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/dbus"
)

// TestConnRealDaemon checks the client against a real dbus-daemon started
// for the test: authentication, Hello, a call with an array reply, and
// the NameAcquired signal the bus sends every new connection. It's one
// end-to-end scenario, so it has no table. It skips where dbus-daemon
// isn't installed.
func TestConnRealDaemon(t *testing.T) {

	t.Parallel()

	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon isn't installed")
	}

	address := startDaemon(t, daemon)

	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	t.Cleanup(cancel)

	conn, err := dbus.Dial(ctx, address)
	if err != nil {
		t.Fatalf("Dial(%s) error = %v", address, err)
	}

	t.Cleanup(func() { closeConn(t, conn) })

	if !strings.HasPrefix(conn.UniqueName(), ":") {
		t.Errorf("UniqueName() = %q, want a unique name", conn.UniqueName())
	}

	body, err := conn.Call(ctx, &dbus.Call{
		Destination: "org.freedesktop.DBus", Path: "/org/freedesktop/DBus", Interface: "org.freedesktop.DBus", Member: "ListNames",
	})
	if err != nil {
		t.Fatalf("ListNames error = %v", err)
	}

	if names, ok := body[0].([]any); !ok || !slices.Contains(names, any(conn.UniqueName())) {
		t.Errorf("ListNames = %v, want it to include %s", body, conn.UniqueName())
	}

	acquired, err := conn.WaitSignal(ctx, func(m *dbus.Message) bool { return m.Member == "NameAcquired" })
	if err != nil {
		t.Fatalf("wait for NameAcquired: %v", err)
	}

	if len(acquired.Body) != 1 || acquired.Body[0] != conn.UniqueName() {
		t.Errorf("NameAcquired body = %v, want [%s]", acquired.Body, conn.UniqueName())
	}
}

// startDaemon starts a private dbus-daemon on an abstract socket and
// returns its address once it's listening. The daemon is killed when the
// test ends.
func startDaemon(t *testing.T, daemon string) string {

	t.Helper()

	//nolint:gosec // G204: daemon is the dbus-daemon found on PATH, and the address is made here
	cmd := exec.CommandContext(t.Context(), daemon,
		"--session", "--nofork", "--nopidfile", "--print-address",
		"--address=unix:abstract=neutron-dbus-test-"+rand.Text())

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("dbus-daemon stdout: %v", err)
	}

	if err = cmd.Start(); err != nil {
		t.Fatalf("start dbus-daemon: %v", err)
	}

	t.Cleanup(func() {

		//nolint:errcheck,gosec // G104: the daemon is being killed, so its exit status says nothing
		cmd.Process.Kill()
		//nolint:errcheck,gosec // G104: as above
		cmd.Wait()
	})

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read the dbus-daemon address: %v", err)
	}

	return strings.TrimSpace(line)
}
