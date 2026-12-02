package drive

import "github.com/jonreyna/neutron/internal/drive/api"

// Domain identifies which pacing pool a Drive request belongs to.
type Domain = api.Domain

const (
	// DomainAPI covers Proton metadata API calls.
	DomainAPI = api.DomainAPI
	// DomainStorage covers block storage uploads and downloads.
	DomainStorage = api.DomainStorage
)
