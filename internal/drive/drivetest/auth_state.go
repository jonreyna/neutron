package drivetest

import (
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/srp"
)

// authState holds the configured SRP account verifier, throwaway OpenPGP
// user/address records, pending SRP challenges, and issued sessions.
type authState struct {
	// username is the expected Proton username.
	username string
	// srpSalt is the 10-byte raw SRP login salt.
	srpSalt []byte
	// verifier is the 256-byte SRP-6a password verifier v = 2^x mod N.
	verifier []byte
	// modulusBytes is the validated 256-byte SRP modulus.
	modulusBytes []byte
	// signedModulus is the cleartext-signed OpenPGP modulus served on
	// /auth/v4/info.
	signedModulus string
	// passwordMode is PasswordModeOne or PasswordModeTwo.
	passwordMode api.PasswordMode
	// twoFAStatus is the 2FA bitmask returned on /auth/v4/info and /auth/v4.
	twoFAStatus api.TwoFAStatus
	// totpCode is the expected 6-digit TOTP code when TOTP 2FA is active.
	totpCode string
	// requireAuth enforces bearer auth on /core/v4/* and /drive/* endpoints.
	requireAuth bool
	// saltsWindowOpen controls whether new logins allow /core/v4/keys/salts.
	saltsWindowOpen bool
	// tamperServerProof corrupts ServerProof in /auth/v4 when true.
	tamperServerProof bool
	// refreshDelay optionally slows POST /auth/v4/refresh for tests.
	refreshDelay time.Duration
	// user is the UserInfo returned by GET /core/v4/users.
	user api.UserInfo
	// addresses is the AddressInfo slice returned by GET /core/v4/addresses.
	addresses []api.AddressInfo
	// salts is the KeySaltInfo slice returned by GET /core/v4/keys/salts.
	salts []api.KeySaltInfo
	// keyPassphrase is the salted key passphrase a session fork hands to
	// the client.
	keyPassphrase []byte
	// forks maps fork selectors to session forks started on
	// GET /auth/v4/sessions/forks.
	forks map[string]*forkRecord
	// challenges maps SRPSession handles to active srp.ServerSession state.
	challenges map[string]*srp.ServerSession
	// sessions maps session UID to authSession state.
	sessions map[string]*authSession
	// refreshCount counts POST /auth/v4/refresh requests served.
	refreshCount int
}
