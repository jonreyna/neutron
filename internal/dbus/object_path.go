package dbus

import "strings"

// ObjectPath is a D-Bus object path, such as /org/freedesktop/secrets.
type ObjectPath string

// RootPath is the object path "/", which D-Bus APIs also use to mean "no
// object", as the Secret Service does for "no prompt needed".
const RootPath ObjectPath = "/"

// Valid reports whether p is a well-formed object path: "/", or "/"
// followed by non-empty elements of ASCII letters, digits and '_',
// separated by single slashes.
func (p ObjectPath) Valid() bool {

	s := string(p)
	if s == "/" {
		return true
	}

	if !strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") {
		return false
	}

	for elem := range strings.SplitSeq(s[1:], "/") {
		if elem == "" || strings.IndexFunc(elem, notPathRune) >= 0 {
			return false
		}
	}

	return true
}

// notPathRune reports whether r can't appear in an object path element.
func notPathRune(r rune) bool {
	return r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
}
