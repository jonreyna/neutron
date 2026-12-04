package dbus

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// SessionBusAddress returns the session bus address: DBUS_SESSION_BUS_ADDRESS
// if it's set, or else the bus socket in XDG_RUNTIME_DIR, where systemd
// puts it. getenv is [os.Getenv] outside tests.
func SessionBusAddress(getenv func(string) string) (string, error) {

	if addr := getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" {
		return addr, nil
	}

	if dir := getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(dir) {
		return "unix:path=" + filepath.Join(dir, "bus"), nil
	}

	return "", fmt.Errorf("%w: set DBUS_SESSION_BUS_ADDRESS or XDG_RUNTIME_DIR", ErrNoSessionBus)
}

// socketNames returns the Unix socket names an address lists, in order:
// a path for unix:path and an abstract name (starting with '@') for
// unix:abstract. Other transports are skipped.
func socketNames(address string) ([]string, error) {

	var names []string

	for entry := range strings.SplitSeq(address, ";") {
		transport, params, ok := strings.Cut(entry, ":")
		if !ok || transport != "unix" {
			continue
		}

		found, err := unixSocketNames(params)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %w", ErrUnsupportedAddress, address, err)
		}

		names = append(names, found...)
	}

	if len(names) == 0 {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAddress, address)
	}

	return names, nil
}

// unixSocketNames returns the socket names in one unix transport's
// comma-separated key=value parameters.
func unixSocketNames(params string) ([]string, error) {

	var names []string

	for kv := range strings.SplitSeq(params, ",") {
		key, value, _ := strings.Cut(kv, "=")

		v, err := url.PathUnescape(value)
		if err != nil {
			return nil, fmt.Errorf("unescape %s: %w", key, err)
		}

		switch key {
		case "path":
			names = append(names, v)
		case "abstract":
			names = append(names, "@"+v)
		default:
		}
	}

	return names, nil
}
