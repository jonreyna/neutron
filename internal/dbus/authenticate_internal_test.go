package dbus

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// TestAuthenticate checks the client side of SASL EXTERNAL against the
// replies a bus can give.
func TestAuthenticate(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name   string
		server string
		sent   string
		err    error
	}{
		{
			name:   "accepted",
			server: "OK 0123456789abcdef0123456789abcdef\r\n",
			sent:   "\x00AUTH EXTERNAL 31303030\r\nBEGIN\r\n",
		},
		{name: "rejected", server: "REJECTED EXTERNAL\r\n", sent: "\x00AUTH EXTERNAL 31303030\r\n", err: ErrAuthRejected},
		{name: "line too long", server: strings.Repeat("x", maxAuthLine+2), sent: "\x00AUTH EXTERNAL 31303030\r\n", err: ErrMalformed},
		{name: "connection closed", server: "OK", sent: "\x00AUTH EXTERNAL 31303030\r\n", err: io.EOF},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			var sent bytes.Buffer

			err := authenticate(&sent, bufio.NewReader(strings.NewReader(tc.server)), 1000)
			if !errors.Is(err, tc.err) {
				t.Fatalf("authenticate() error = %v, want %v", err, tc.err)
			}

			if sent.String() != tc.sent {
				t.Errorf("sent %q, want %q", sent.String(), tc.sent)
			}
		})
	}
}
