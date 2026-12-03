package drivetest

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/srp"
)

const (
	// defaultTestUsername is the default fake Proton account email.
	defaultTestUsername = "test@proton.me"
	// defaultTestPassword is the default fake SRP login password.
	defaultTestPassword = "test-password"
	// defaultDisplayName is the display name on fake user and address items.
	defaultDisplayName = "Test User"
	// corruptKeyData is an intentionally invalid private key fixture payload.
	corruptKeyData = "not-a-valid-key"
	// defaultUserID is the fake user identifier.
	defaultUserID = "user-1"
	// defaultUserKeyID is the fake primary user key identifier.
	defaultUserKeyID = "user-key-1"
	// defaultAddressID is the fake primary address identifier.
	defaultAddressID = "addr-1"
	// defaultAddressKeyID is the fake primary address key identifier.
	defaultAddressKeyID = "addr-key-1"
	// addressTokenBytes is the random byte length of a migrated address key
	// token before hex encoding.
	addressTokenBytes = 32
	// bearerPrefix is the Authorization header scheme prefix.
	bearerPrefix = "Bearer "
	// scopeFull is the post-login granted token scope string.
	scopeFull = "full self mail drive"
	// scopeLocked is the pre-2FA granted token scope string.
	scopeLocked = "locked"
	// testModulusSigned is a genuine Proton-signed 2048-bit SRP modulus
	// from ProtonMail/go-srp (MIT) so srp.VerifyModulus succeeds offline.
	testModulusSigned = "-----BEGIN PGP SIGNED MESSAGE-----\n" +
		"Hash: SHA256\n\n" +
		"o4ycZ14/7LfHkuSKWNlpQEh6bwLMVKvo0MFqVq9wHXwkZ/zMcqYaVhqNvLyDB0WY" +
		"5Uv/Bo23JQsox52lM+4jPydw9/A9saAj8erLCc3ZaZHxOl/a8tlYTq7FeDrbhSSg" +
		"ivwTKJ5Y9otla/U8FATZBxqi7nqDihS5/7x/yK3VRnEsBG1i5DcY1UQK3KD9i9v7" +
		"N2QTuGFYnRCv0MFsHzrQZWvUa1NsUhozU5PSV5s7hZkb/p6J3B9ybD6+LzuLS9fy" +
		"LMcVdxzn2WUXG7JLeBbqsoECUfq9KP2waTzVLELOenWUV1wbioceJsaiP97ViwNJ" +
		"dnKx1ICoYu2c+z8ctVcqlw==\n" +
		"-----BEGIN PGP SIGNATURE-----\n" +
		"Version: ProtonMail\n" +
		"Comment: https://protonmail.com\n\n" +
		"wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAB02wD5AOhMNS/K6/nvaeRhTr5n\n" +
		"iDGMalQccYlb58XzUEhqf3sBAOcTsz0fP3PVdMQYBbqcBl9Y6LGIG9DF4B4H\n" +
		"ZeLCoyYN\n" +
		"=cAxM\n" +
		"-----END PGP SIGNATURE-----\n"
)

// ConfigureAccount installs or replaces the fake Proton SRP account and
// throwaway OpenPGP user/address keys served by s, and populates the root
// share and root folder with real encrypted keys so MyFiles decrypts
// end-to-end.
func (s *Server) ConfigureAccount(cfg *AccountConfig) error {

	state, addrKey, err := newAuthState(cfg, s.maxSpace)
	if err != nil {
		return err
	}

	rootFixture, err := buildRootDriveCrypto(s.shareID, s.rootLinkID, state.username, addrKey)
	if err != nil {
		return err
	}

	s.mu.Lock()
	s.auth = state
	s.rootShare = &rootFixture.share
	if root := s.nodes[s.rootLinkID]; root != nil {
		rootFixture.link.CreateTime = root.link.CreateTime
		rootFixture.link.ModifyTime = root.link.ModifyTime
		root.link = rootFixture.link
		root.folder = &rootFixture.folder
	}

	s.mu.Unlock()

	return nil
}

// buildRootDriveCrypto creates real encrypted root share and root folder
// keys under addrKey so MyFiles and path resolution work offline.
func buildRootDriveCrypto(
	shareID string,
	rootLinkID string,
	email string,
	addrKey *pgp.Key,
) (rootDriveFixture, error) {

	model := cryptomodel.New(nil)
	shareNode, err := model.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  addrKey,
		SigningKey: addrKey,
		File:       false,
	})
	if err != nil {
		return rootDriveFixture{}, fmt.Errorf("generate root share key: %w", err)
	}

	rootNode, err := model.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  shareNode.Key,
		SigningKey: addrKey,
		File:       false,
	})
	if err != nil {
		return rootDriveFixture{}, fmt.Errorf("generate root folder key: %w", err)
	}

	rootHashKey, err := model.GenerateHashKey(rootNode.Key)
	if err != nil {
		return rootDriveFixture{}, fmt.Errorf("generate root hash key: %w", err)
	}

	rootName, err := model.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       "root",
		ParentKey:  shareNode.Key,
		SigningKey: addrKey,
	})
	if err != nil {
		return rootDriveFixture{}, fmt.Errorf("encrypt root folder name: %w", err)
	}

	return assembleRootDriveFixture(shareID, rootLinkID, email, shareNode, rootNode, rootHashKey, rootName), nil
}

// assembleRootDriveFixture builds the API structs for the fake root share
// and root folder.
func assembleRootDriveFixture(
	shareID string,
	rootLinkID string,
	email string,
	shareNode *cryptomodel.GeneratedNodeKey,
	rootNode *cryptomodel.GeneratedNodeKey,
	rootHashKey *cryptomodel.GeneratedHashKey,
	rootName string,
) rootDriveFixture {

	return rootDriveFixture{
		share: api.ShareInfo{
			ShareID:             shareID,
			CreatorEmail:        email,
			Key:                 shareNode.ArmoredKey,
			Passphrase:          shareNode.ArmoredPassphrase,
			PassphraseSignature: shareNode.ArmoredPassphraseSignature,
			AddressID:           defaultAddressID,
		},
		link: api.LinkInfo{
			LinkID:                  rootLinkID,
			Type:                    api.LinkTypeFolder,
			State:                   api.LinkStateActive,
			Name:                    rootName,
			NameSignatureEmail:      email,
			NodeKey:                 rootNode.ArmoredKey,
			NodePassphrase:          rootNode.ArmoredPassphrase,
			NodePassphraseSignature: rootNode.ArmoredPassphraseSignature,
			SignatureEmail:          email,
		},
		folder: api.FolderInfo{
			NodeHashKey: rootHashKey.ArmoredHashKey,
		},
	}
}

// ExpireAccessTokens marks every currently issued session's access token as
// expired so the next authenticated requests receive HTTP 401.
func (s *Server) ExpireAccessTokens() {

	s.mu.Lock()
	if s.auth != nil {
		for _, sess := range s.auth.sessions {
			sess.accessExpired = true
		}
	}

	s.mu.Unlock()
}

// RevokeRefreshTokens invalidates every issued session's refresh token so
// POST /auth/v4/refresh fails with CodeRefreshTokenInvalid (10013).
func (s *Server) RevokeRefreshTokens() {

	s.mu.Lock()
	if s.auth != nil {
		for _, sess := range s.auth.sessions {
			sess.refreshRevoked = true
		}
	}

	s.mu.Unlock()
}

// CloseSaltsWindow closes the key-salt window on all existing and future
// sessions so GET /core/v4/keys/salts returns HTTP 403.
func (s *Server) CloseSaltsWindow() {

	s.mu.Lock()
	if s.auth != nil {
		s.auth.saltsWindowOpen = false
		for _, sess := range s.auth.sessions {
			sess.saltsAllowed = false
		}
	}

	s.mu.Unlock()
}

// RefreshCount returns the number of POST /auth/v4/refresh requests served
// by s since the account was configured.
func (s *Server) RefreshCount() int {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		return 0
	}

	return s.auth.refreshCount
}

// newAuthState constructs a complete fake Proton account with a verified
// SRP-6a verifier and throwaway OpenPGP user and address keys.
func newAuthState(cfg *AccountConfig, maxSpace int64) (*authState, *pgp.Key, error) {

	c := normalizeAccountConfig(cfg)

	modulusBytes, err := srp.VerifyModulus([]byte(testModulusSigned))
	if err != nil {
		return nil, nil, fmt.Errorf("verify test modulus: %w", err)
	}

	srpSalt := make([]byte, srp.SaltSize)
	if _, err = rand.Read(srpSalt); err != nil {
		return nil, nil, fmt.Errorf("generate SRP salt: %w", err)
	}

	verifier, err := srp.Verifier(srp.Version4, []byte(c.Password), srpSalt, modulusBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("compute SRP verifier: %w", err)
	}

	fixtures, err := buildAccountFixtures(c.Username, []byte(c.MailboxPassword), maxSpace, &c)
	if err != nil {
		return nil, nil, err
	}

	passwordMode := api.PasswordModeOne
	if c.TwoPassword {
		passwordMode = api.PasswordModeTwo
	}

	return &authState{
		username:          c.Username,
		srpSalt:           srpSalt,
		verifier:          verifier,
		modulusBytes:      modulusBytes,
		signedModulus:     testModulusSigned,
		passwordMode:      passwordMode,
		twoFAStatus:       c.TwoFAStatus,
		totpCode:          c.TOTPCode,
		requireAuth:       c.RequireAuth,
		saltsWindowOpen:   !c.DisableSaltsWindow,
		tamperServerProof: c.TamperServerProof,
		refreshDelay:      c.RefreshDelay,
		user:              fixtures.user,
		addresses:         fixtures.addresses,
		salts:             fixtures.salts,
		keyPassphrase:     fixtures.keyPassphrase,
		forks:             make(map[string]*forkRecord),
		challenges:        make(map[string]*srp.ServerSession),
		sessions:          make(map[string]*authSession),
	}, fixtures.addressKey, nil
}

// normalizeAccountConfig applies defaults to cfg and resolves derived
// TwoPassword and TwoFAStatus flags.
func normalizeAccountConfig(cfg *AccountConfig) AccountConfig {

	var c AccountConfig
	if cfg != nil {
		c = *cfg
	}

	c.Username = nonEmptyOr(c.Username, defaultTestUsername)
	c.Password = nonEmptyOr(c.Password, defaultTestPassword)
	c.MailboxPassword = nonEmptyOr(c.MailboxPassword, c.Password)

	if c.MailboxPassword != c.Password {
		c.TwoPassword = true
	}

	if c.TOTPCode != "" && c.TwoFAStatus == 0 {
		c.TwoFAStatus = api.TwoFAStatusTOTP
	}

	return c
}

// buildAccountFixtures generates throwaway user and address OpenPGP keys
// locked with the bcrypt-salted mailbox passphrase.
func buildAccountFixtures(
	username string,
	mailboxPass []byte,
	maxSpace int64,
	cfg *AccountConfig,
) (accountFixtures, error) {

	keySalt := make([]byte, srp.KeySaltSize)
	if _, err := rand.Read(keySalt); err != nil {
		return accountFixtures{}, fmt.Errorf("generate key salt: %w", err)
	}

	saltedPass, err := srp.KeyPassphrase(mailboxPass, keySalt)
	if err != nil {
		return accountFixtures{}, fmt.Errorf("derive key passphrase: %w", err)
	}

	defer clear(saltedPass)

	now := time.Now().UTC().Truncate(time.Second)
	userKey, userArmored, err := generateArmoredKey(username, saltedPass, now)
	if err != nil {
		return accountFixtures{}, fmt.Errorf("generate user key: %w", err)
	}

	var (
		addrKeyInfo api.AccountKeyInfo
		addrKey     *pgp.Key
	)

	if cfg.LegacyAddressKey {
		addrKey, addrKeyInfo, err = buildLegacyAddressKey(username, saltedPass, now)
	} else {
		addrKey, addrKeyInfo, err = buildMigratedAddressKey(username, userKey, now)
	}

	if err != nil {
		return accountFixtures{}, err
	}

	fixtures := assembleAccountFixtures(username, userArmored, &addrKeyInfo, keySalt, maxSpace, cfg)
	fixtures.addressKey = addrKey
	fixtures.keyPassphrase = bytes.Clone(saltedPass)

	return fixtures, nil
}

// assembleAccountFixtures builds the UserInfo, AddressInfo, and
// KeySaltInfo payloads from generated key material.
func assembleAccountFixtures(
	username string,
	userArmored string,
	addrKeyInfo *api.AccountKeyInfo,
	keySalt []byte,
	maxSpace int64,
	cfg *AccountConfig,
) accountFixtures {

	userKeys := []api.AccountKeyInfo{
		{
			ID:         defaultUserKeyID,
			PrivateKey: userArmored,
			Primary:    true,
			Active:     true,
			Flags:      api.KeyFlagNotCompromised | api.KeyFlagNotObsolete,
		},
	}

	addrKeys := []api.AccountKeyInfo{*addrKeyInfo}
	if cfg.IncludeUnreadableKey {
		userKeys = append(userKeys, unreadableFixtureKeys("user")...)
		addrKeys = append(addrKeys, unreadableFixtureKeys("addr")...)
	}

	return accountFixtures{
		user: api.UserInfo{
			ID:          defaultUserID,
			Name:        username,
			DisplayName: defaultDisplayName,
			Email:       username,
			Keys:        userKeys,
			MaxSpace:    maxSpace,
		},
		addresses: []api.AddressInfo{
			{
				ID:          defaultAddressID,
				Email:       username,
				Send:        true,
				Receive:     true,
				Status:      api.AddressStatusEnabled,
				Type:        api.AddressTypeOriginal,
				Order:       1,
				DisplayName: defaultDisplayName,
				Keys:        addrKeys,
			},
		},
		salts: []api.KeySaltInfo{
			{
				ID:      defaultUserKeyID,
				KeySalt: base64.StdEncoding.EncodeToString(keySalt),
			},
		},
	}
}

// buildLegacyAddressKey creates a non-migrated address key locked directly
// with saltedPass.
func buildLegacyAddressKey(email string, saltedPass []byte, now time.Time) (*pgp.Key, api.AccountKeyInfo, error) {

	key, armored, err := generateArmoredKey(email, saltedPass, now)
	if err != nil {
		return nil, api.AccountKeyInfo{}, fmt.Errorf("generate legacy address key: %w", err)
	}

	return key, api.AccountKeyInfo{
		ID:         defaultAddressKeyID,
		PrivateKey: armored,
		Primary:    true,
		Active:     true,
		Flags:      api.KeyFlagNotCompromised | api.KeyFlagNotObsolete,
	}, nil
}

// buildMigratedAddressKey creates a migrated address key locked with a
// random hex token encrypted and detached-signed by userKey.
func buildMigratedAddressKey(email string, userKey *pgp.Key, now time.Time) (*pgp.Key, api.AccountKeyInfo, error) {

	tokenRaw := make([]byte, addressTokenBytes)
	if _, err := rand.Read(tokenRaw); err != nil {
		return nil, api.AccountKeyInfo{}, fmt.Errorf("generate address token: %w", err)
	}

	token := []byte(hex.EncodeToString(tokenRaw))
	defer clear(token)

	key, armoredKey, err := generateArmoredKey(email, token, now)
	if err != nil {
		return nil, api.AccountKeyInfo{}, fmt.Errorf("generate migrated address key: %w", err)
	}

	encToken, err := pgp.Encrypt(rand.Reader, token, &pgp.Encryption{
		Recipients: []*pgp.Key{userKey.Public()},
		Time:       now,
	})
	if err != nil {
		return nil, api.AccountKeyInfo{}, fmt.Errorf("encrypt address token: %w", err)
	}

	armoredToken, err := armor.Encode(&armor.Block{
		Type:     armor.TypeMessage,
		Data:     encToken,
		Checksum: true,
	})
	if err != nil {
		return nil, api.AccountKeyInfo{}, fmt.Errorf("armor address token: %w", err)
	}

	sigBytes, err := pgp.SignDetached(userKey, token, packet.SignatureBinary, now)
	if err != nil {
		return nil, api.AccountKeyInfo{}, fmt.Errorf("sign address token: %w", err)
	}

	armoredSig, err := armor.Encode(&armor.Block{
		Type:     armor.TypeSignature,
		Data:     sigBytes,
		Checksum: true,
	})
	if err != nil {
		return nil, api.AccountKeyInfo{}, fmt.Errorf("armor address token signature: %w", err)
	}

	return key, api.AccountKeyInfo{
		ID:         defaultAddressKeyID,
		PrivateKey: armoredKey,
		Token:      string(armoredToken),
		Signature:  string(armoredSig),
		Primary:    true,
		Active:     true,
		Flags:      api.KeyFlagNotCompromised | api.KeyFlagNotObsolete,
	}, nil
}

// generateArmoredKey creates one locked throwaway OpenPGP key and returns
// both the unlocked handle and its armored secret-key representation.
func generateArmoredKey(userID string, passphrase []byte, now time.Time) (*pgp.Key, string, error) {

	key, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     userID,
		Passphrase: passphrase,
		Time:       now,
	})
	if err != nil {
		return nil, "", fmt.Errorf("generate key: %w", err)
	}

	raw, err := key.Append(nil)
	if err != nil {
		return nil, "", fmt.Errorf("serialize key: %w", err)
	}

	armored, err := armor.Encode(&armor.Block{
		Type:     armor.TypePrivateKey,
		Data:     raw,
		Checksum: true,
	})
	if err != nil {
		return nil, "", fmt.Errorf("armor key: %w", err)
	}

	return key, string(armored), nil
}

// unreadableFixtureKeys returns an inactive key and a corrupt active key
// for testing resilient key skipping.
func unreadableFixtureKeys(prefix string) []api.AccountKeyInfo {

	return []api.AccountKeyInfo{
		{
			ID:         prefix + "-key-inactive",
			PrivateKey: corruptKeyData,
			Primary:    false,
			Active:     false,
		},
		{
			ID:         prefix + "-key-corrupt",
			PrivateKey: corruptKeyData,
			Primary:    false,
			Active:     true,
		},
	}
}

// routeAuth dispatches /auth/v4/* and /core/v4/* requests. It returns true
// when the path was handled.
func (s *Server) routeAuth(w http.ResponseWriter, r *http.Request) bool {

	if s.routeFork(w, r) {
		return true
	}

	switch r.Method + " " + r.URL.Path {
	case http.MethodPost + " /auth/v4/info":
		s.handleAuthInfo(w, r)
	case http.MethodPost + " /auth/v4":
		s.handleAuth(w, r)
	case http.MethodPost + " /auth/v4/2fa":
		s.handleAuthTwoFA(w, r)
	case http.MethodPost + " /auth/v4/refresh":
		s.handleAuthRefresh(w, r)
	case http.MethodGet + " /core/v4/keys/salts":
		s.handleKeySalts(w, r)
	case http.MethodGet + " /core/v4/users":
		s.handleUser(w, r)
	case http.MethodGet + " /core/v4/addresses":
		s.handleAddresses(w, r)
	default:
		return false
	}

	return true
}

// requireSession validates the caller's X-Pm-Uid and Authorization bearer
// token when an account with RequireAuth is configured.
func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) bool {

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil || !s.auth.requireAuth {
		return true
	}

	uid := r.Header.Get(headerUID)
	token := strings.TrimPrefix(r.Header.Get("Authorization"), bearerPrefix)

	sess, ok := s.auth.sessions[uid]
	if !ok || token == "" || sess.accessToken != token || sess.accessExpired {
		writeError(w, http.StatusUnauthorized, api.CodeInvalidValue, "invalid access token", nil)

		return false
	}

	if sess.twoFAPending {
		writeError(w, http.StatusForbidden, api.CodeNotEnoughPermissions, "2FA required", nil)

		return false
	}

	return true
}

// handleAuthInfo serves POST /auth/v4/info.
func (s *Server) handleAuthInfo(w http.ResponseWriter, r *http.Request) {

	var req api.AuthInfoRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "account not configured", nil)

		return
	}

	srpSess, err := srp.NewServerSession(s.auth.modulusBytes, s.auth.verifier)
	if err != nil {
		writeError(w, http.StatusInternalServerError, api.CodeInvalidValue, err.Error(), nil)

		return
	}

	srpID := s.nextIDLocked("srp")
	s.auth.challenges[srpID] = srpSess

	writeOK(w, api.CodeOK, api.AuthInfoResponse{
		Version:         srp.Version4,
		Modulus:         s.auth.signedModulus,
		ServerEphemeral: base64.StdEncoding.EncodeToString(srpSess.Ephemeral()),
		Salt:            base64.StdEncoding.EncodeToString(s.auth.srpSalt),
		SRPSession:      srpID,
		TwoFA:           api.AuthTwoFAInfo{Enabled: s.auth.twoFAStatus},
	})
}

// handleAuth serves POST /auth/v4.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {

	var req api.AuthRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "account not configured", nil)

		return
	}

	serverProof, ok := s.verifyAuthRequestLocked(w, &req)
	if !ok {
		return
	}

	uid := s.nextIDLocked("uid")
	accessToken := s.nextIDLocked("access")
	refreshToken := s.nextIDLocked("refresh")
	twoFAPending := s.auth.twoFAStatus != 0

	s.auth.sessions[uid] = &authSession{
		uid:          uid,
		accessToken:  accessToken,
		refreshToken: refreshToken,
		twoFAPending: twoFAPending,
		saltsAllowed: s.auth.saltsWindowOpen,
	}

	scope := scopeFull
	if twoFAPending {
		scope = scopeLocked
	}

	writeOK(w, api.CodeOK, api.AuthResponse{
		UserID:       s.auth.user.ID,
		UID:          uid,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ServerProof:  base64.StdEncoding.EncodeToString(serverProof),
		Scope:        scope,
		TwoFA:        api.AuthTwoFAInfo{Enabled: s.auth.twoFAStatus},
		PasswordMode: s.auth.passwordMode,
	})
}

// verifyAuthRequestLocked checks the SRP challenge and client proof under
// s.mu, writing the HTTP error response and returning false on failure.
func (s *Server) verifyAuthRequestLocked(w http.ResponseWriter, req *api.AuthRequest) ([]byte, bool) {

	srpSess, ok := s.auth.challenges[req.SRPSession]
	delete(s.auth.challenges, req.SRPSession)
	if !ok || req.Username != s.auth.username {
		writeError(w, http.StatusUnprocessableEntity, api.CodePasswordWrong, "incorrect login credentials", nil)

		return nil, false
	}

	clientEph, err := base64.StdEncoding.DecodeString(req.ClientEphemeral)
	if err != nil {
		writeError(w, http.StatusBadRequest, api.CodeInvalidValue, "invalid client ephemeral", nil)

		return nil, false
	}

	clientProof, err := base64.StdEncoding.DecodeString(req.ClientProof)
	if err != nil {
		writeError(w, http.StatusBadRequest, api.CodeInvalidValue, "invalid client proof", nil)

		return nil, false
	}

	serverProof, verified := srpSess.Verify(clientEph, clientProof)
	if !verified {
		writeError(w, http.StatusUnprocessableEntity, api.CodePasswordWrong, "incorrect login credentials", nil)

		return nil, false
	}

	if s.auth.tamperServerProof && len(serverProof) > 0 {
		serverProof[0] ^= 0x01
	}

	return serverProof, true
}

// handleAuthTwoFA serves POST /auth/v4/2fa.
func (s *Server) handleAuthTwoFA(w http.ResponseWriter, r *http.Request) {

	var req api.AuthTwoFARequest
	if !decodeJSON(w, r, &req) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "account not configured", nil)

		return
	}

	uid := r.Header.Get(headerUID)
	token := strings.TrimPrefix(r.Header.Get("Authorization"), bearerPrefix)

	sess, ok := s.auth.sessions[uid]
	if !ok || sess.accessToken != token || sess.accessExpired {
		writeError(w, http.StatusUnauthorized, api.CodeInvalidValue, "invalid access token", nil)

		return
	}

	if req.TwoFactorCode != s.auth.totpCode {
		writeError(w, http.StatusUnprocessableEntity, api.CodePasswordWrong, "incorrect two-factor code", nil)

		return
	}

	sess.twoFAPending = false

	writeOK(w, api.CodeOK, api.AuthTwoFAResponse{Scope: scopeFull})
}

// handleAuthRefresh serves POST /auth/v4/refresh.
func (s *Server) handleAuthRefresh(w http.ResponseWriter, r *http.Request) {

	var req api.AuthRefreshRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	s.mu.Lock()
	if s.auth == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, api.CodeNotExists, "account not configured", nil)

		return
	}

	delay := s.auth.refreshDelay
	s.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.auth.refreshCount++

	sess, ok := s.auth.sessions[req.UID]
	if !ok || sess.refreshRevoked || req.RefreshToken == "" || sess.refreshToken != req.RefreshToken {
		writeError(w, http.StatusUnprocessableEntity, api.CodeRefreshTokenInvalid, "invalid refresh token", nil)

		return
	}

	sess.accessToken = s.nextIDLocked("access")
	sess.refreshToken = s.nextIDLocked("refresh")
	sess.accessExpired = false

	writeOK(w, api.CodeOK, api.AuthRefreshResponse{
		UID:          sess.uid,
		AccessToken:  sess.accessToken,
		RefreshToken: sess.refreshToken,
		Scope:        scopeFull,
	})
}

// handleKeySalts serves GET /core/v4/keys/salts.
func (s *Server) handleKeySalts(w http.ResponseWriter, r *http.Request) {

	if !s.requireSession(w, r) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "account not configured", nil)

		return
	}

	uid := r.Header.Get(headerUID)
	sess := s.auth.sessions[uid]
	if !s.auth.saltsWindowOpen || (sess != nil && !sess.saltsAllowed) {
		writeError(w, http.StatusForbidden, api.CodeNotEnoughPermissions, "key salts require recent login", nil)

		return
	}

	writeOK(w, api.CodeOK, api.KeySaltsResponse{KeySalts: s.auth.salts})
}

// handleUser serves GET /core/v4/users.
func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {

	if !s.requireSession(w, r) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "account not configured", nil)

		return
	}

	writeOK(w, api.CodeOK, api.UserResponse{User: s.auth.user})
}

// handleAddresses serves GET /core/v4/addresses.
func (s *Server) handleAddresses(w http.ResponseWriter, r *http.Request) {

	if !s.requireSession(w, r) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.auth == nil {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "account not configured", nil)

		return
	}

	writeOK(w, api.CodeOK, api.AddressesResponse{Addresses: s.auth.addresses})
}
