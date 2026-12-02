package syncx

// flightCall holds the shared outcome of one in-flight [SingleFlight] call.
type flightCall[V any] struct {
	// done closes once fn returns and val and err are populated.
	done chan struct{}
	// val is the result returned by fn.
	val V
	// err is the error returned by fn.
	err error
	// dups counts the callers that joined this call while it was in
	// flight, not counting the leader that runs fn. Guarded by
	// [SingleFlight] mu.
	dups int
}
