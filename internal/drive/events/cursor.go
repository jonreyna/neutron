package events

// Cursor is an opaque Proton Drive volume event cursor token returned by
// [Client.LatestCursor] and [Client.Poll].
type Cursor string
