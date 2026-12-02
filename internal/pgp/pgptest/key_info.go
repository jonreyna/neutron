package pgptest

// KeyInfo describes a key [KeyHandler.ReadKey] read.
type KeyInfo struct {
	// Primary is the primary key.
	Primary ComponentInfo
	// UserIDs are the valid User IDs, in order.
	UserIDs []string
	// Subkeys are the subkeys, in order.
	Subkeys []ComponentInfo
}
