// Package watch implements continuous one-way synchronization from a local
// directory tree to Proton Drive using Linux inotify, quiet-period event
// coalescing, cookie-based rename pairing, a sliding delete cap, remote
// event polling, and periodic safety reconciles.
package watch
