package main

import (
	"github.com/jonreyna/neutron/internal/keyring"
	"github.com/jonreyna/neutron/internal/profile"
)

// newProfile returns the profile called name, able to keep its session in
// the OS keyring that the session bus in proc's environment leads to.
func newProfile(name string, proc *process) (profile.Profile, error) {

	prof, err := profile.New(name, proc.getenv)
	if err != nil {
		return profile.Profile{}, err //nolint:wrapcheck // profile.New's errors already name the profile
	}

	prof.Secrets = keyring.New(proc.getenv)

	return prof, nil
}
