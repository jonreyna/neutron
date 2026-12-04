package dbus_test

import (
	"testing"

	"github.com/jonreyna/neutron/internal/dbus"
)

// TestObjectPathValid checks the object path grammar.
func TestObjectPathValid(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		path dbus.ObjectPath
		want bool
	}{
		{name: "root", path: "/", want: true},
		{name: "nested", path: "/org/freedesktop/secrets/collection/Default_5fkeyring", want: true},
		{name: "digits", path: "/a/1", want: true},
		{name: "empty", path: ""},
		{name: "relative", path: "org/freedesktop"},
		{name: "trailing slash", path: "/org/"},
		{name: "double slash", path: "/org//x"},
		{name: "dash", path: "/org/free-desktop"},
		{name: "dot", path: "/org.freedesktop"},
		{name: "non-ASCII", path: "/café"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got := tc.path.Valid(); got != tc.want {
				t.Errorf("ObjectPath(%q).Valid() = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}
