package nodes

import (
	"container/list"
	"sync"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// nodeCache is a concurrency-safe bounded LRU cache of decrypted Drive nodes
// and their unlocked keys, with O(1) child lookup indexes bounded to the same
// capacity.
type nodeCache struct {
	// mu guards all cache structures.
	mu sync.Mutex
	// capacity is the maximum number of nodes retained at once.
	capacity int
	// entries maps link ID to its list element in order.
	entries map[string]*list.Element
	// order maintains recency order with most recently used at Front.
	order *list.List
	// byParent maps (parentID, decryptedName) to active cached child link ID.
	byParent map[string]string
	// byHash maps (parentID, nameHash) to active cached child link ID.
	byHash map[string]string
}

const (
	// DefaultCacheCapacity is the default bounded LRU size for [Store].
	DefaultCacheCapacity = 2048
	// keySeparator separates parent IDs from names or hashes in lookup keys;
	// neither Drive link IDs nor valid node names contain NUL.
	keySeparator = "\x00"
)

// newNodeCache allocates a bounded LRU cache holding at most capacity nodes.
func newNodeCache(capacity int) *nodeCache {

	if capacity <= 0 {
		capacity = DefaultCacheCapacity
	}

	return &nodeCache{
		capacity: capacity,
		entries:  make(map[string]*list.Element),
		order:    list.New(),
		byParent: make(map[string]string),
		byHash:   make(map[string]string),
	}
}

// get returns the cached [Entry] for id and marks it most recently used.
func (c *nodeCache) get(id string) (*Entry, bool) {

	c.mu.Lock()
	defer c.mu.Unlock()

	return c.hitLocked(id)
}

// lookupChild looks up an active child of parentID by wire hash first and
// decrypted name second, promoting a hit to most recently used.
func (c *nodeCache) lookupChild(parentID, name, hash string) (*Entry, bool) {

	c.mu.Lock()
	defer c.mu.Unlock()

	if hash != "" {
		if id, ok := c.byHash[childLookupKey(parentID, hash)]; ok {
			if entry, hit := c.hitLocked(id); hit {
				return entry, true
			}
		}
	}

	if name != "" {
		if id, ok := c.byParent[childLookupKey(parentID, name)]; ok {
			if entry, hit := c.hitLocked(id); hit {
				return entry, true
			}
		}
	}

	return nil, false
}

// put inserts or updates entry in the cache and evicts the least recently
// used entry whenever the cache exceeds its capacity.
func (c *nodeCache) put(entry *Entry) {

	if entry == nil || entry.Node.ID == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.entries[entry.Node.ID]; ok {
		if ce, valid := cacheEntryOf(elem); valid {
			c.removeIndexesLocked(ce)
			ce.entry = entry
			c.addIndexesLocked(ce)
			c.order.MoveToFront(elem)
		}

		return
	}

	ce := &cacheEntry{
		id:    entry.Node.ID,
		entry: entry,
	}
	c.addIndexesLocked(ce)
	elem := c.order.PushFront(ce)
	c.entries[entry.Node.ID] = elem

	for c.order.Len() > c.capacity {
		c.evictOldestLocked()
	}
}

// delete removes id and its child lookup indexes from the cache.
func (c *nodeCache) delete(id string) {

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.entries[id]
	if !ok {
		return
	}

	c.removeElementLocked(elem)
}

// len returns the current number of cached entries.
func (c *nodeCache) len() int {

	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()

	return n
}

// cap returns the maximum number of entries retained by c.
func (c *nodeCache) cap() int { return c.capacity }

// hitLocked promotes id to MRU and returns its entry when present.
func (c *nodeCache) hitLocked(id string) (*Entry, bool) {

	elem, ok := c.entries[id]
	if !ok {
		return nil, false
	}

	ce, valid := cacheEntryOf(elem)
	if !valid {
		return nil, false
	}

	c.order.MoveToFront(elem)

	return ce.entry, true
}

// evictOldestLocked removes the least recently used entry from c.
func (c *nodeCache) evictOldestLocked() {

	back := c.order.Back()
	if back == nil {
		return
	}

	c.removeElementLocked(back)
}

// removeElementLocked deletes elem from entries, order, and lookup indexes.
func (c *nodeCache) removeElementLocked(elem *list.Element) {

	if ce, valid := cacheEntryOf(elem); valid {
		c.removeIndexesLocked(ce)
		delete(c.entries, ce.id)
	}

	c.order.Remove(elem)
}

// addIndexesLocked registers active child lookup keys for ce.
func (c *nodeCache) addIndexesLocked(ce *cacheEntry) {

	node := &ce.entry.Node
	if node.State != api.LinkStateActive || node.ParentID == "" {
		return
	}

	if node.Name != "" {
		ce.parentKey = childLookupKey(node.ParentID, node.Name)
		c.byParent[ce.parentKey] = ce.id
	}

	if node.NameHash != "" {
		ce.hashKey = childLookupKey(node.ParentID, node.NameHash)
		c.byHash[ce.hashKey] = ce.id
	}
}

// removeIndexesLocked deletes lookup keys owned by ce.
func (c *nodeCache) removeIndexesLocked(ce *cacheEntry) {

	if ce.parentKey != "" {
		if c.byParent[ce.parentKey] == ce.id {
			delete(c.byParent, ce.parentKey)
		}

		ce.parentKey = ""
	}

	if ce.hashKey != "" {
		if c.byHash[ce.hashKey] == ce.id {
			delete(c.byHash, ce.hashKey)
		}

		ce.hashKey = ""
	}
}

// cacheEntryOf safely extracts *cacheEntry from a list element.
func cacheEntryOf(elem *list.Element) (*cacheEntry, bool) {

	ce, ok := elem.Value.(*cacheEntry)

	return ce, ok
}

// childLookupKey builds a unique lookup key pairing parentID with a child
// name or hash.
func childLookupKey(parentID, value string) string {

	return parentID + keySeparator + value
}
