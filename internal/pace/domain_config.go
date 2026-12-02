package pace

// DomainConfig bounds AIMD concurrency for one request domain.
type DomainConfig struct {
	// Initial is the starting concurrency limit.
	Initial int
	// Min is the floor below which multiplicative decrease will not drop.
	// Values <= 0 default to 1.
	Min int
	// Max is the ceiling above which additive increase will not grow.
	Max int
}
