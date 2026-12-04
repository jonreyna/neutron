package dbus_test

import (
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/dbus"
)

// TestSessionBusAddress checks where the session bus address comes from.
func TestSessionBusAddress(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		env  map[string]string
		want string
		err  error
	}{
		{
			name: "explicit address wins",
			env:  map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/x/bus", "XDG_RUNTIME_DIR": "/run/user/1000"},
			want: "unix:path=/x/bus",
		},
		{name: "runtime directory", env: map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}, want: "unix:path=/run/user/1000/bus"},
		{name: "relative runtime directory", env: map[string]string{"XDG_RUNTIME_DIR": "run"}, err: dbus.ErrNoSessionBus},
		{name: "nothing set", env: map[string]string{}, err: dbus.ErrNoSessionBus},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := dbus.SessionBusAddress(func(k string) string { return tc.env[k] })
			if !errors.Is(err, tc.err) || got != tc.want {
				t.Errorf("SessionBusAddress() = %q, %v, want %q, %v", got, err, tc.want, tc.err)
			}
		})
	}
}
