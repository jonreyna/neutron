package nodes

// cacheEntry stores one cached node entry and its indexed lookup keys inside
// [nodeCache].
type cacheEntry struct {
	// id is the cached node's link identifier.
	id string
	// entry holds the decrypted node metadata and unlocked keys.
	entry *Entry
	// parentKey records the indexed (parentID, name) key when active.
	parentKey string
	// hashKey records the indexed (parentID, nameHash) key when active.
	hashKey string
}
