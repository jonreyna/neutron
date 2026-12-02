package nodes

// Entry pairs a decrypted Drive [Node] with its unlocked [NodeKeys].
type Entry struct {
	// Node is the decrypted Drive link metadata.
	Node Node
	// Keys holds the unlocked cryptographic keys for Node.
	Keys *NodeKeys
}
