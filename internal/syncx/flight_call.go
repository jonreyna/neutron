package syncx

// flightCall holds the shared outcome of one in-flight [SingleFlight] call.
type flightCall[V any] struct {
	// done closes once fn returns and val and err are populated.
	done chan struct{}
	// val is the result returned by fn.
	val V
	// err is the error returned by fn.
	err error
}
