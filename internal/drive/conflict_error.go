package drive

import "github.com/jonreyna/neutron/internal/drive/api"

// ConflictError reports a Proton Code 2500 conflict along with the
// conflicting link and revision IDs.
type ConflictError = api.ConflictError
