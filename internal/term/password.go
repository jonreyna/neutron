//go:build linux

package term

import (
	"errors"
	"fmt"
	"io"
	"syscall"
	"unsafe"
)

// maxPasswordBytes caps a password read to bound allocation on unexpected
// input streams.
const maxPasswordBytes = 4096

// ErrPasswordTooLong reports a password line exceeding [maxPasswordBytes].
var ErrPasswordTooLong = errors.New("term: password exceeds maximum length")

// IsTerminal reports whether fd refers to a Linux terminal device.
func IsTerminal(fd int) bool {

	if fd < 0 {
		return false
	}

	_, err := getTermios(fd)

	return err == nil
}

// ReadPassword reads a line of input from terminal file descriptor fd with
// local echo disabled, strips the trailing newline or carriage return, and
// always restores the original terminal settings before returning.
func ReadPassword(fd int) ([]byte, error) {

	if fd < 0 {
		return nil, fmt.Errorf("read password: %w", syscall.EBADF)
	}

	oldState, err := getTermios(fd)
	if err != nil {
		return nil, fmt.Errorf("read terminal state: %w", err)
	}

	newState := oldState
	newState.Lflag &^= syscall.ECHO
	newState.Lflag |= syscall.ICANON | syscall.ISIG
	newState.Iflag |= syscall.ICRNL

	if err := setTermios(fd, &newState); err != nil {
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}

	password, readErr := readLineUnbuffered(fd)

	restoreErr := setTermios(fd, &oldState)
	if restoreErr != nil {
		restoreErr = fmt.Errorf("restore terminal state: %w", restoreErr)
	}

	if readErr != nil || restoreErr != nil {
		clear(password)

		return nil, errors.Join(readErr, restoreErr)
	}

	return password, nil
}

// readLineUnbuffered reads one line from fd one byte at a time so unread
// bytes after the newline remain available on fd.
func readLineUnbuffered(fd int) ([]byte, error) {

	var (
		buf [1]byte
		out []byte
	)

	for {
		n, err := readByte(fd, buf[:])
		if err != nil {
			return out, err
		}

		if n == 0 {
			if len(out) == 0 {
				return nil, io.EOF
			}

			return trimTrailingCR(out), nil
		}

		if buf[0] == '\n' {
			return trimTrailingCR(out), nil
		}

		if len(out) >= maxPasswordBytes {
			return out, ErrPasswordTooLong
		}

		out = append(out, buf[0])
	}
}

// readByte reads up to one byte from fd, retrying automatically on EINTR.
func readByte(fd int, buf []byte) (int, error) {

	for {
		n, err := syscall.Read(fd, buf)
		if errors.Is(err, syscall.EINTR) {
			continue
		}

		if err != nil {
			return 0, fmt.Errorf("read password byte: %w", err)
		}

		return n, nil
	}
}

// trimTrailingCR removes a trailing carriage return if present.
func trimTrailingCR(b []byte) []byte {

	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}

	return b
}

// getTermios reads the Linux termios settings for fd via TCGETS.
func getTermios(fd int) (syscall.Termios, error) {

	var state syscall.Termios
	//nolint:gosec // G103: Linux ioctl TCGETS requires a pointer to Termios
	if err := ioctlPtr(fd, syscall.TCGETS, unsafe.Pointer(&state)); err != nil {
		return syscall.Termios{}, err
	}

	return state, nil
}

// setTermios writes Linux termios settings to fd via TCSETS.
func setTermios(fd int, state *syscall.Termios) error {
	//nolint:gosec // G103: Linux ioctl TCSETS requires a pointer to Termios
	return ioctlPtr(fd, syscall.TCSETS, unsafe.Pointer(state))
}

// ioctlPtr invokes a Linux ioctl syscall passing arg as its pointer operand.
func ioctlPtr(fd int, req uintptr, arg unsafe.Pointer) error {

	//nolint:dogsled // syscall.Syscall returns two unused registers for ioctl
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg))
	if errno != 0 {
		return fmt.Errorf("ioctl %#x: %w", req, errno)
	}

	return nil
}
