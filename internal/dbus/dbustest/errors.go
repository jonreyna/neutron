package dbustest

import "errors"

// errAuthNotExternal reports a client that asked for a SASL mechanism
// other than EXTERNAL.
var errAuthNotExternal = errors.New("auth not external")
