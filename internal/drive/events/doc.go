// Package events polls Proton Drive v2 volume change feeds using a saved
// cursor, invalidates affected entries in the node cache, and maps expired
// cursors to [api.ErrCursorExpired].
package events
