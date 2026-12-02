package account

import "context"

// RefreshHook is invoked whenever a [Client] rotates its session tokens via
// POST /auth/v4/refresh. Callers use it to persist the updated [Session]
// atomically with 0600 permissions.
type RefreshHook func(ctx context.Context, session Session) error
