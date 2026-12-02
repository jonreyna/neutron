package pipeline

// uploadKind distinguishes a newly created Drive file from a revision update
// on an existing file.
type uploadKind uint8

const (
	// uploadCreated records a newly created Drive file.
	uploadCreated uploadKind = iota
	// uploadRevised records a new revision on an existing Drive file.
	uploadRevised
)
