package main

import (
	"bytes"
	"strings"

	"github.com/jonreyna/neutron/internal/drive/drivetest"
)

// stderrSignIn is a test stderr that plays the user: when neutron login
// --browser prints its sign-in URL, it approves that sign-in on the fake
// server, so the command's first poll gets the session.
type stderrSignIn struct {
	// srv is the fake server that approves the sign-in.
	srv *drivetest.Server
	// buf holds everything written so far.
	buf bytes.Buffer
	// err is the error from approving, if any.
	err error
}

// Write records p and approves the first complete sign-in URL line.
func (s *stderrSignIn) Write(p []byte) (int, error) {

	n, _ := s.buf.Write(p)

	for line := range strings.Lines(s.buf.String()) {
		if strings.HasPrefix(line, "https://") && strings.HasSuffix(line, "\n") && s.err == nil {
			s.err = s.srv.ApproveSignIn(strings.TrimSpace(line))
		}
	}

	return n, nil
}
