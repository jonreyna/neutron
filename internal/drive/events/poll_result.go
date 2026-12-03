package events

// PollResult holds the drained events and next cursor returned by
// [Client.Poll].
type PollResult struct {
	// Events holds the volume change events in server chronological order.
	Events []Event
	// Cursor is the latest volume event cursor to save for the next poll.
	Cursor Cursor
	// More reports whether the server indicated additional pages remained
	// when the per-poll page cap was reached.
	More bool
}
