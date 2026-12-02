package store

import (
	"container/list"
	"sync"
)

// blockCache is a bounded LRU cache of decoded table blocks (64 x 64 KiB
// by default), safe for concurrent use.
type blockCache struct {
	// mu protects items and order.
	mu sync.Mutex
	// capacity is the maximum number of cached blocks.
	capacity int
	// items maps block index number to its LRU list element.
	items map[int]*list.Element
	// order keeps most-recently-used blocks at the front.
	order *list.List
}

// defaultCacheBlocks is the default LRU capacity (64 x 64 KiB = 4 MiB raw).
const defaultCacheBlocks = 64

// newBlockCache creates a blockCache holding at most capacity blocks.
func newBlockCache(capacity int) *blockCache {

	return &blockCache{
		capacity: capacity,
		items:    make(map[int]*list.Element, capacity),
		order:    list.New(),
	}
}

// get returns the cached block for id if present, promoting it to MRU.
func (c *blockCache) get(id int) (*block, bool) {

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[id]
	if !ok {
		return nil, false
	}

	c.order.MoveToFront(elem)

	node, ok := elem.Value.(cacheNode)
	if !ok {
		return nil, false
	}

	return node.blk, true
}

// put inserts blk for id, evicting the least-recently-used block if full.
func (c *blockCache) put(id int, blk *block) {

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[id]; ok {
		elem.Value = cacheNode{id: id, blk: blk}
		c.order.MoveToFront(elem)

		return
	}

	if c.order.Len() >= c.capacity {
		oldest := c.order.Back()
		if oldest != nil {
			c.order.Remove(oldest)

			if node, ok := oldest.Value.(cacheNode); ok {
				delete(c.items, node.id)
			}
		}
	}

	c.items[id] = c.order.PushFront(cacheNode{id: id, blk: blk})
}
