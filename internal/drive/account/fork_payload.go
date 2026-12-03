package account

// forkPayload is the JSON that Proton's account page encrypts for the
// client that started a session fork.
type forkPayload struct {
	// Type is the payload kind; Proton's official CLI ignores it.
	Type string `json:"type"`
	// KeyPassword is the salted key passphrase that unlocks the user's
	// keys, the same value [Login] derives.
	KeyPassword string `json:"keyPassword"` //nolint:tagliatelle // Proton names this field keyPassword
}
