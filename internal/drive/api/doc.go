// Package api implements the Proton Drive v2 HTTP wire layer: routes and
// JSON DTOs tracked against ProtonDriveApps/sdk js/v0.25.0, Proton error
// decoding and sentinel mapping, the x-pm-appversion header builder, and
// a default request-pacing gate with Retry-After and exponential backoff.
//
// [Client] sends all metadata calls through [DomainAPI] and block storage
// transfers through [DomainStorage], invoking [GateInterface] around every
// attempt. JSON and multipart block bodies are buffered as byte slices so
// retries can replay them cleanly after rate limits, 5xx errors, or
// dropped connections.
//
// Proton API errors decode to [*Error], with [CodeAlreadyExists] (2500)
// wrapped in [*ConflictError]. Sentinel errors ([ErrNotFound],
// [ErrQuotaExceeded], [ErrHumanVerification], [ErrCursorExpired], and
// [ErrUnauthorized]) work with [errors.Is].
package api
