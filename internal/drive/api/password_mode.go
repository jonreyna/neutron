package api

// PasswordMode reports whether a Proton account uses a single password or
// separate login and mailbox passwords.
type PasswordMode int

const (
	// PasswordModeOne uses the login password to derive the key passphrase.
	PasswordModeOne PasswordMode = 1
	// PasswordModeTwo requires a separate mailbox password to derive the
	// key passphrase.
	PasswordModeTwo PasswordMode = 2
)
