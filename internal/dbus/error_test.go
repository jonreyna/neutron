package dbus_test

import (
	"testing"

	"github.com/jonreyna/neutron/internal/dbus"
)

// TestErrorError checks how an error reply prints, with and without a
// message.
func TestErrorError(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		err  *dbus.Error
		want string
	}{
		{name: "name only", err: &dbus.Error{Name: "org.example.Error.Failed"}, want: "org.example.Error.Failed"},
		{name: "name and message", err: &dbus.Error{Name: "org.example.Error.Failed", Message: "no"}, want: "org.example.Error.Failed: no"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got := tc.err.Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
		})
	}
}
