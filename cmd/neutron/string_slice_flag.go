package main

import "strings"

// stringSliceFlag collects repeatable flag values such as --exclude.
type stringSliceFlag []string

// String formats collected values as a comma-separated string.
func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }

// Set appends one flag occurrence to s.
func (s *stringSliceFlag) Set(v string) error {

	*s = append(*s, v)

	return nil
}
