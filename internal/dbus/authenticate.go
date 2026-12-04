package dbus

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// maxAuthLine bounds one line of the SASL exchange.
const maxAuthLine = 16 << 10

// authenticate runs the SASL EXTERNAL exchange that starts every
// connection: a NUL octet, AUTH EXTERNAL with uid in hex, OK from the
// server, then BEGIN. It reads the server's lines from r, which goes on to
// read the connection's messages.
func authenticate(w io.Writer, r *bufio.Reader, uid int) error {

	id := hex.EncodeToString([]byte(strconv.Itoa(uid)))
	if _, err := io.WriteString(w, "\x00AUTH EXTERNAL "+id+"\r\n"); err != nil {
		return fmt.Errorf("send auth: %w", err)
	}

	line, err := readAuthLine(r)
	if err != nil {
		return err
	}

	if !strings.HasPrefix(line, "OK ") {
		return fmt.Errorf("%w: %q", ErrAuthRejected, line)
	}

	if _, err := io.WriteString(w, "BEGIN\r\n"); err != nil {
		return fmt.Errorf("send begin: %w", err)
	}

	return nil
}

// readAuthLine reads one CRLF-terminated line of the SASL exchange.
func readAuthLine(r *bufio.Reader) (string, error) {

	var b strings.Builder

	for b.Len() <= maxAuthLine {
		c, err := r.ReadByte()
		if err != nil {
			return "", fmt.Errorf("read auth reply: %w", err)
		}

		if c == '\n' {
			return strings.TrimSuffix(b.String(), "\r"), nil
		}

		b.WriteByte(c)
	}

	return "", fmt.Errorf("%w: auth line over %d bytes", ErrMalformed, maxAuthLine)
}
