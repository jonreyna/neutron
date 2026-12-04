package dbus_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/dbus"
	"github.com/jonreyna/neutron/internal/dbus/dbustest"
)

// testTimeout bounds each wait in these tests, so a bug fails the test
// instead of hanging it.
const testTimeout = 10 * time.Second

// TestConnCall checks method calls through a fake bus: a reply's body,
// an error reply, and a call nobody answers.
func TestConnCall(t *testing.T) {

	t.Parallel()

	bus := dbustest.New(t, func(call *dbus.Message) dbustest.Reply {

		switch call.Member {
		case "Echo":
			return dbustest.Reply{Signature: call.Signature, Body: call.Body}
		case "Fail":
			return dbustest.ErrorReply("org.example.Error.Failed", "it failed")
		default:
			return dbustest.ErrorReply("org.freedesktop.DBus.Error.UnknownMethod", call.Member)
		}
	})

	tests := []struct {
		name string
		call dbus.Call
		want []any
		err  string
	}{
		{name: "reply", call: dbus.Call{Member: "Echo", Signature: "su", Args: []any{"hi", uint32(7)}}, want: []any{"hi", uint32(7)}},
		{name: "error reply", call: dbus.Call{Member: "Fail"}, err: "org.example.Error.Failed: it failed"},
		{name: "unknown method", call: dbus.Call{Member: "Nope"}, err: "org.freedesktop.DBus.Error.UnknownMethod: Nope"},
	}

	conn := dial(t, bus)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			call := tc.call
			call.Destination, call.Path, call.Interface = "org.example.Service", "/org/example", "org.example.Service"

			got, err := conn.Call(t.Context(), &call)
			if tc.err != "" {
				var replyErr *dbus.Error
				if !errors.As(err, &replyErr) || replyErr.Error() != tc.err {
					t.Fatalf("Call() error = %v, want %s", err, tc.err)
				}

				return
			}

			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Call() = %#v, %v, want %#v", got, err, tc.want)
			}
		})
	}
}

// TestConnUniqueName checks that Dial keeps the name the bus's Hello
// returned.
func TestConnUniqueName(t *testing.T) {

	t.Parallel()

	if got := dial(t, dbustest.New(t, nil)).UniqueName(); got != ":1.1" {
		t.Errorf("UniqueName() = %q, want :1.1", got)
	}
}

// TestConnWaitSignal checks that a signal received before the wait
// starts is kept for it, that signals the match refuses stay queued, and
// that a wait gives up when its context ends.
func TestConnWaitSignal(t *testing.T) {

	t.Parallel()

	bus := dbustest.New(t, nil)
	conn := dial(t, bus)

	if err := conn.AddMatch(t.Context(), "type='signal'"); err != nil {
		t.Fatalf("AddMatch() error = %v", err)
	}

	for _, member := range []string{"First", "Second"} {
		if err := bus.Emit(&dbus.Message{Path: "/org/example", Interface: "org.example.Signals", Member: member}); err != nil {
			t.Fatalf("Emit(%s) error = %v", member, err)
		}
	}

	tests := []struct {
		name   string
		member string
		err    error
	}{
		{name: "second signal first", member: "Second"},
		{name: "first signal still queued", member: "First"},
		{name: "no such signal", member: "Third", err: context.DeadlineExceeded},
	}

	for _, tc := range tests {
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)

		got, err := conn.WaitSignal(ctx, func(m *dbus.Message) bool { return m.Member == tc.member })

		cancel()

		if !errors.Is(err, tc.err) || (err == nil && got.Member != tc.member) {
			t.Errorf("%s: WaitSignal() = %v, %v, want %s, %v", tc.name, got, err, tc.member, tc.err)
		}
	}
}

// TestConnCallInterrupted checks the two ways a call that has no reply
// yet ends: its context is canceled, or the connection closes.
func TestConnCallInterrupted(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name      string
		interrupt func(t *testing.T, cancel context.CancelFunc, conn *dbus.Conn)
		err       error
	}{
		{name: "context canceled", interrupt: func(_ *testing.T, cancel context.CancelFunc, _ *dbus.Conn) { cancel() }, err: context.Canceled},
		{name: "connection closed", interrupt: func(t *testing.T, _ context.CancelFunc, conn *dbus.Conn) {
			t.Helper()
			closeConn(t, conn)
		}, err: dbus.ErrClosed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			started, release := make(chan struct{}), make(chan struct{})

			bus := dbustest.New(t, func(*dbus.Message) dbustest.Reply {

				close(started)
				<-release

				return dbustest.Reply{}
			})

			t.Cleanup(func() { close(release) })

			conn, err := dbus.Dial(t.Context(), bus.Address)
			if err != nil {
				t.Fatalf("Dial() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			go func() {

				<-started
				tc.interrupt(t, cancel, conn)
			}()

			call := &dbus.Call{Destination: "org.example.Service", Path: "/", Member: "Block"}
			if _, err := conn.Call(ctx, call); !errors.Is(err, tc.err) {
				t.Errorf("Call() error = %v, want %v", err, tc.err)
			}

			if !errors.Is(tc.err, dbus.ErrClosed) {
				closeConn(t, conn)
			}
		})
	}
}

// TestDialFails checks the errors Dial returns before any bus answers.
func TestDialFails(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		address string
		err     error
	}{
		{name: "unsupported transport", address: "tcp:host=localhost,port=1", err: dbus.ErrUnsupportedAddress},
		{name: "no listener", address: "unix:abstract=neutron-dbus-test-nobody-listens"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			conn, err := dbus.Dial(t.Context(), tc.address)
			if err == nil || (tc.err != nil && !errors.Is(err, tc.err)) {
				t.Errorf("Dial() = %v, %v, want an error matching %v", conn, err, tc.err)
			}
		})
	}
}

// dial connects to bus, closing the connection when the test ends.
func dial(t *testing.T, bus *dbustest.Bus) *dbus.Conn {

	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()

	conn, err := dbus.Dial(ctx, bus.Address)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}

	t.Cleanup(func() { closeConn(t, conn) })

	return conn
}

// closeConn closes conn, failing the test if closing fails.
func closeConn(t *testing.T, conn *dbus.Conn) {

	t.Helper()

	if err := conn.Close(); err != nil {
		t.Errorf("Close() error = %v", err)
	}
}
