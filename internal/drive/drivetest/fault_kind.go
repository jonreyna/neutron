package drivetest

import "fmt"

// FaultKind identifies the failure behavior injected by a [Fault].
type FaultKind uint8

const (
	// FaultStatus writes an HTTP status code and optional Retry-After
	// header with a minimal JSON or text error body.
	FaultStatus FaultKind = iota + 1
	// FaultDropConnection hijacks and closes the client's TCP connection
	// without writing a response.
	FaultDropConnection
	// FaultAPIError writes a Proton JSON error body carrying Status, Code,
	// Message, and optional Details.
	FaultAPIError
)

// String returns the fault kind name for test diagnostics.
func (k FaultKind) String() string {

	switch k {
	case FaultStatus:
		return "status"
	case FaultDropConnection:
		return "drop_connection"
	case FaultAPIError:
		return "api_error"
	default:
		return fmt.Sprintf("fault_kind(%d)", k)
	}
}
