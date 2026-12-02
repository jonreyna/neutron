//go:build linux

package term

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// ptyPair holds the master and slave files of an opened Linux PTY.
type ptyPair struct {
	// master is the controlling /dev/ptmx side written by the test.
	master *os.File
	// slave is the /dev/pts/N terminal side passed to ReadPassword.
	slave *os.File
}

// TestIsTerminal checks terminal detection against a pseudo-terminal, a
// pipe, and an invalid file descriptor.
func TestIsTerminal(t *testing.T) {

	t.Parallel()

	pty := openPTY(t)
	t.Cleanup(func() { closeFile(t, pty.master) })
	t.Cleanup(func() { closeFile(t, pty.slave) })

	if !IsTerminal(int(pty.slave.Fd())) {
		t.Fatal("IsTerminal(pty slave) = false, want true")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	t.Cleanup(func() { closeFile(t, r) })
	t.Cleanup(func() { closeFile(t, w) })

	if IsTerminal(int(r.Fd())) {
		t.Fatal("IsTerminal(pipe) = true, want false")
	}

	if IsTerminal(-1) {
		t.Fatal("IsTerminal(-1) = true, want false")
	}
}

// TestReadPasswordSuccessAndNoEcho verifies that ReadPassword reads
// passwords without echoing them to the PTY master and restores ECHO
// afterward.
func TestReadPasswordSuccessAndNoEcho(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"plain", "correct-horse-battery\n", "correct-horse-battery"},
		{"crlf", "with-cr\r\n", "with-cr"},
		{"empty", "\n", ""},
		{"utf8", "pässwörd-π\n", "pässwörd-π"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			pty := openPTY(t)
			defer closeFile(t, pty.master)
			defer closeFile(t, pty.slave)

			slaveFD := int(pty.slave.Fd())
			before, err := getTermios(slaveFD)
			if err != nil {
				t.Fatalf("getTermios before: %v", err)
			}

			if before.Lflag&syscall.ECHO == 0 {
				t.Fatal("expected ECHO enabled initially on PTY slave")
			}

			type result struct {
				pw  []byte
				err error
			}

			resCh := make(chan result, 1)
			go func() {
				pw, readErr := ReadPassword(slaveFD)
				resCh <- result{pw: pw, err: readErr}
			}()

			waitForEchoOff(t, slaveFD)

			if _, writeErr := pty.master.WriteString(tc.input); writeErr != nil {
				t.Fatalf("write master: %v", writeErr)
			}

			res := <-resCh
			if res.err != nil {
				t.Fatalf("ReadPassword: %v", res.err)
			}

			if string(res.pw) != tc.want {
				t.Fatalf("ReadPassword = %q, want %q", res.pw, tc.want)
			}

			after, err := getTermios(slaveFD)
			if err != nil {
				t.Fatalf("getTermios after: %v", err)
			}

			if after.Lflag != before.Lflag || after.Iflag != before.Iflag {
				t.Fatalf(
					"termios not restored: Lflag %#x != %#x, Iflag %#x != %#x",
					after.Lflag, before.Lflag, after.Iflag, before.Iflag,
				)
			}

			assertNothingEchoed(t, int(pty.master.Fd()))
		})
	}
}

// TestReadPasswordRestoresStateOnError verifies that terminal settings are
// restored when ReadPassword returns an error (too long or EOF) and that
// non-terminal descriptors fail cleanly.
func TestReadPasswordRestoresStateOnError(t *testing.T) {

	t.Parallel()

	t.Run("restores termios on ErrPasswordTooLong", func(t *testing.T) {

		t.Parallel()

		pty := openPTY(t)
		defer closeFile(t, pty.master)
		defer closeFile(t, pty.slave)

		slaveFD := int(pty.slave.Fd())
		before, err := getTermios(slaveFD)
		if err != nil {
			t.Fatalf("getTermios before: %v", err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, readErr := ReadPassword(slaveFD)
			errCh <- readErr
		}()

		waitForEchoOff(t, slaveFD)

		// Canonical PTY buffers cap a single line at 4095 bytes; sending
		// VEOF (0x04) after each 2048-byte chunk flushes it to the reader
		// without terminating the read until maxPasswordBytes is exceeded.
		chunk := append(bytes.Repeat([]byte("a"), 2048), 0x04)
		for range 3 {
			if _, wErr := pty.master.Write(chunk); wErr != nil {
				t.Fatalf("write oversize chunk: %v", wErr)
			}
		}

		readErr := <-errCh
		if !errors.Is(readErr, ErrPasswordTooLong) {
			t.Fatalf("ReadPassword oversize = %v, want ErrPasswordTooLong", readErr)
		}

		after, err := getTermios(slaveFD)
		if err != nil {
			t.Fatalf("getTermios after: %v", err)
		}

		if after.Lflag != before.Lflag || after.Iflag != before.Iflag {
			t.Fatalf("termios not restored after error: got Lflag=%#x, want %#x", after.Lflag, before.Lflag)
		}
	})

	t.Run("restores termios on EOF", func(t *testing.T) {

		t.Parallel()

		pty := openPTY(t)
		defer closeFile(t, pty.master)
		defer closeFile(t, pty.slave)

		slaveFD := int(pty.slave.Fd())
		before, err := getTermios(slaveFD)
		if err != nil {
			t.Fatalf("getTermios before: %v", err)
		}

		errCh := make(chan error, 1)
		go func() {
			_, readErr := ReadPassword(slaveFD)
			errCh <- readErr
		}()

		waitForEchoOff(t, slaveFD)

		// Send Ctrl-D (VEOF = 0x04) on an empty line so canonical read
		// returns 0 bytes (clean EOF) while the PTY stays open for TCSETS.
		if _, wErr := pty.master.Write([]byte{0x04}); wErr != nil {
			t.Fatalf("write EOF to master: %v", wErr)
		}

		readErr := <-errCh
		if !errors.Is(readErr, io.EOF) {
			t.Fatalf("ReadPassword on EOF = %v, want io.EOF", readErr)
		}

		after, err := getTermios(slaveFD)
		if err != nil {
			t.Fatalf("getTermios after: %v", err)
		}

		if after.Lflag != before.Lflag {
			t.Fatalf("ECHO not restored after EOF: got Lflag=%#x, want %#x", after.Lflag, before.Lflag)
		}
	})

	t.Run("non-terminal and negative fd return error", func(t *testing.T) {

		t.Parallel()

		if _, err := ReadPassword(-1); !errors.Is(err, syscall.EBADF) {
			t.Fatalf("ReadPassword(-1) = %v, want EBADF", err)
		}

		r, w, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}

		defer closeFile(t, r)
		defer closeFile(t, w)

		if _, err := ReadPassword(int(r.Fd())); !errors.Is(err, syscall.ENOTTY) {
			t.Fatalf("ReadPassword(pipe) = %v, want ENOTTY", err)
		}
	})
}

// openPTY opens a Linux pseudo-terminal master/slave pair through /dev/ptmx
// using TIOCSPTLCK and TIOCGPTN ioctls.
func openPTY(t *testing.T) ptyPair {

	t.Helper()

	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}

	var unlock int32
	//nolint:gosec // G103: Linux ioctl TIOCSPTLCK requires a pointer to int32
	if ioctlErr := ioctlPtr(int(master.Fd()), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); ioctlErr != nil {
		closeFile(t, master)
		t.Fatalf("TIOCSPTLCK: %v", ioctlErr)
	}

	var ptyNum uint32
	//nolint:gosec // G103: Linux ioctl TIOCGPTN requires a pointer to uint32
	if ioctlErr := ioctlPtr(int(master.Fd()), syscall.TIOCGPTN, unsafe.Pointer(&ptyNum)); ioctlErr != nil {
		closeFile(t, master)
		t.Fatalf("TIOCGPTN: %v", ioctlErr)
	}

	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)
	slave, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		closeFile(t, master)
		t.Fatalf("open %s: %v", slavePath, err)
	}

	return ptyPair{master: master, slave: slave}
}

// waitForEchoOff polls slaveFD until ECHO is cleared by ReadPassword.
func waitForEchoOff(t *testing.T, slaveFD int) {

	t.Helper()

	for range 500 {
		st, err := getTermios(slaveFD)
		if err != nil {
			t.Fatalf("getTermios while waiting for echo off: %v", err)
		}

		if st.Lflag&syscall.ECHO == 0 {
			return
		}

		time.Sleep(time.Millisecond)
	}

	t.Fatal("timed out waiting for ReadPassword to disable ECHO")
}

// assertNothingEchoed checks with a non-blocking read that masterFD has no
// echoed bytes waiting.
func assertNothingEchoed(t *testing.T, masterFD int) {

	t.Helper()

	if err := syscall.SetNonblock(masterFD, true); err != nil {
		t.Fatalf("SetNonblock master: %v", err)
	}

	var buf [64]byte
	n, err := syscall.Read(masterFD, buf[:])
	if n > 0 {
		t.Fatalf("unexpected echoed bytes on PTY master: %q", buf[:n])
	}

	if err != nil && !errors.Is(err, syscall.EAGAIN) {
		t.Fatalf("read master: %v", err)
	}
}

// closeFile closes f and reports any error on t.
func closeFile(t *testing.T, f *os.File) {

	t.Helper()

	if err := f.Close(); err != nil {
		t.Errorf("close %s: %v", f.Name(), err)
	}
}
