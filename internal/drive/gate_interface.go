package drive

import "github.com/jonreyna/neutron/internal/drive/api"

// GateInterface paces outbound Drive requests across [DomainAPI] and
// [DomainStorage].
type GateInterface = api.GateInterface
