package pipeline

// retryMode controls whether a file failing with upload.ErrFileChanged may be
// deferred for one end-of-run retry.
type retryMode uint8

const (
	// retryDeferAllowed defers ErrFileChanged to the end-of-run pass.
	retryDeferAllowed retryMode = iota
	// retryFinalPass treats ErrFileChanged as a permanent failure.
	retryFinalPass
)
