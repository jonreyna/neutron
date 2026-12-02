// Package drive is neutron's internal Proton Drive client layer.
//
// In step D1 it exposes the shared wire error types ([APIError],
// [ConflictError]), sentinel errors ([ErrNotFound], [ErrQuotaExceeded],
// [ErrHumanVerification], [ErrCursorExpired], [ErrFileChanged]), pacing
// types ([Domain], [GateInterface]), and delegates wire transport to
// internal/drive/api. Higher-level account, crypto, node, upload,
// download, and event operations build on top of these types in steps
// D2 through D8.
package drive
