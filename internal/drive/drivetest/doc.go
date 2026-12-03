// Package drivetest provides an in-memory fake Proton Drive v2 server
// backed by [net/http/httptest], with fault injection and strict-mode
// protocol validation.
//
// Strict mode is enabled by default and mirrors Proton's server checks
// using internal/pgp so protocol bugs fail offline:
//   - block verifier token math against the revision's VerificationCode;
//   - block SHA-256 hash consistency with uploaded ciphertext;
//   - manifest signature verification over ordered 32-byte block digests;
//   - XAttr length limit (65,535 characters);
//   - revision SEIPD version consistency across a file's revisions.
//
// Fault injection lets tests simulate HTTP 429 with Retry-After, 502 bad
// gateway responses, dropped TCP connections, 2500 conflicts, 2501 not
// found, quota exhaustion, and 9001 human verification gates.
//
// [Server.ConfigureAccount] enables Proton's SRP-6a login, TOTP 2FA,
// two-password mode, token rotation, key salts, and throwaway OpenPGP user
// and address keys backed by [internal/srp] and [internal/pgp]. It also
// serves session forks, the browser sign-in of Proton's official CLI:
// [Server.ApproveSignIn] plays the user signing in on the account page.
package drivetest
