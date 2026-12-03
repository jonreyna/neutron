// Package account implements Proton account authentication, keyring
// unlocking, and concurrent-safe session token refresh for neutron.
//
// [Login] runs Proton's SRP-6a handshake via [internal/srp], handles TOTP
// two-factor authentication and two-password (mailbox password) mode,
// derives the salted key passphrase inside Proton's post-login key-salt
// window, and verifies that the user and address OpenPGP keyrings unlock
// with [internal/pgp]. Callers should display [Disclosure] before prompting
// the user for credentials and persist the returned [Session] JSON with
// 0600 permissions.
//
// [LoginBrowser] signs in the way Proton's official CLI does, through a
// session fork: it shows a URL for Proton's account page, the user signs in
// there (the page handles two factor authentication and CAPTCHAs), and the
// page hands back a child session and the salted key passphrase, encrypted
// with a key that only ever travels in the URL's fragment.
//
// [Client] wraps a [Session] and provides a pre-configured [*api.Client]
// whose 401 refresh hook uses [syncx.SingleFlight] so concurrent
// unauthorized responses trigger at most one POST /auth/v4/refresh request.
// Whenever tokens rotate, [Client] updates its credentials and invokes the
// optional [RefreshHook] so callers can persist the rotated session
// atomically. [Client.Unlock] and [Unlock] fetch /core/v4/users and
// /core/v4/addresses and unlock both user and address keyrings without
// touching /core/v4/keys/salts again.
package account
