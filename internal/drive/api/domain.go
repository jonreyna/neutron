package api

import "fmt"

// Domain identifies which pacing pool a Drive request belongs to.
type Domain uint8

const (
	// DomainAPI covers Proton metadata API calls.
	DomainAPI Domain = iota + 1
	// DomainStorage covers block storage uploads and downloads.
	DomainStorage
)

// String returns the domain name for logs and error messages.
func (d Domain) String() string {

	switch d {
	case DomainAPI:
		return "api"
	case DomainStorage:
		return "storage"
	default:
		return fmt.Sprintf("domain(%d)", d)
	}
}
