//go:build linux

package term

// readUnderTest is one blocking read for TestReadContextCanceled and the
// hooks the test calls around it.
type readUnderTest struct {
	// read starts the read and blocks until it returns. It closes finished
	// once the underlying read has ended.
	read func(finished chan<- struct{}) ([]byte, error)
	// waiting returns once the read is waiting for input.
	waiting func()
	// checkRestored checks the state the read must leave behind.
	checkRestored func()
	// release lets the abandoned background read finish.
	release func()
}
