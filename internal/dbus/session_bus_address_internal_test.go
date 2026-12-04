package dbus

import (
	"errors"
	"slices"
	"testing"
)

// TestSocketNames checks which socket names an address yields, in order.
func TestSocketNames(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		address string
		want    []string
		err     error
	}{
		{name: "path", address: "unix:path=/run/user/1000/bus", want: []string{"/run/user/1000/bus"}},
		{name: "abstract", address: "unix:abstract=dbus-x,guid=0123", want: []string{"@dbus-x"}},
		{name: "escaped path", address: "unix:path=/tmp/a%20b", want: []string{"/tmp/a b"}},
		{
			name:    "fallbacks in order, other transports skipped",
			address: "tcp:host=localhost,port=1;unix:path=/a;unix:abstract=b",
			want:    []string{"/a", "@b"},
		},
		{name: "tcp only", address: "tcp:host=localhost,port=1", err: ErrUnsupportedAddress},
		{name: "unix without a socket", address: "unix:tmpdir=/tmp", err: ErrUnsupportedAddress},
		{name: "bad escape", address: "unix:path=/a%zz", err: ErrUnsupportedAddress},
		{name: "empty", address: "", err: ErrUnsupportedAddress},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := socketNames(tc.address)
			if !errors.Is(err, tc.err) || !slices.Equal(got, tc.want) {
				t.Errorf("socketNames(%q) = %q, %v, want %q, %v", tc.address, got, err, tc.want, tc.err)
			}
		})
	}
}
