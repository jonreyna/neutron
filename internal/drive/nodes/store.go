package nodes

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/syncx"
)

// Store discovers the user's primary Proton Drive volume, caches decrypted
// nodes and unlocked keys in a bounded LRU cache, resolves Drive paths,
// iterates folder children, and creates folders. Store is safe for concurrent
// use.
type Store struct {
	// api sends Proton Drive v2 HTTP requests.
	api *api.Client
	// crypto encrypts and decrypts node keys, names, hash keys, and XAttr.
	crypto cryptomodel.Interface
	// keyrings holds the unlocked account user and address OpenPGP keys.
	keyrings *account.Keyrings
	// verifyKeys holds all unlocked account public keys for best-effort
	// signature checks.
	verifyKeys *pgp.Keyring
	// logger records structured past-tense diagnostic events.
	logger *slog.Logger
	// cache bounds retained decrypted nodes and unlocked keys.
	cache *nodeCache

	// bootMu guards boot.
	bootMu sync.RWMutex
	// boot caches volume, share, and root identifiers after bootstrap.
	boot *bootstrapState
	// bootFlight deduplicates concurrent initial MyFiles bootstrap calls.
	bootFlight syncx.SingleFlight[string, *bootstrapState]
	// loadFlight deduplicates concurrent cache-miss fetches for one link ID.
	loadFlight syncx.SingleFlight[string, *Entry]
	// resolveFlight deduplicates concurrent segment resolutions/creations.
	resolveFlight syncx.SingleFlight[string, Node]
}

const (
	// bootstrapFlightKey is the singleflight key for MyFiles discovery.
	bootstrapFlightKey = "bootstrap"
	// flightTimeout bounds detached singleflight network calls when a caller
	// cancels early.
	flightTimeout = 2 * time.Minute
	// loadLinksBatchSize caps link IDs fetched per LoadLinks request (under
	// Proton's 150-link server limit).
	loadLinksBatchSize = 100
	// logKeyVolumeID is the slog attribute key for Drive volume identifiers.
	logKeyVolumeID = "volume_id"
	// logKeyLinkID is the slog attribute key for Drive link identifiers.
	logKeyLinkID = "link_id"
	// logKeyParentID is the slog attribute key for parent folder IDs.
	logKeyParentID = "parent_id"
)

// New constructs a [Store] using cfg. Both cfg.API and cfg.Keyrings are
// required.
func New(cfg *Config) (*Store, error) {

	if cfg == nil || cfg.API == nil {
		return nil, ErrMissingAPI
	}

	if cfg.Keyrings == nil {
		return nil, ErrMissingKeyrings
	}

	crypto := cfg.Crypto
	if crypto == nil {
		crypto = cryptomodel.New(nil)
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &Store{
		api:        cfg.API,
		crypto:     crypto,
		keyrings:   cfg.Keyrings,
		verifyKeys: buildVerifyKeyring(cfg.Keyrings),
		logger:     logger,
		cache:      newNodeCache(cfg.CacheCapacity),
	}, nil
}

// Volume discovers the primary Drive volume (if not already bootstrapped)
// and queries live storage usage and quota from GET /drive/volumes/{id}.
func (s *Store) Volume(ctx context.Context) (Volume, error) {

	boot, err := s.ensureBootstrap(ctx)
	if err != nil {
		return Volume{}, err
	}

	resp, err := s.api.Volume(ctx, boot.volumeID)
	if err != nil {
		return Volume{}, fmt.Errorf("fetch volume %s: %w", boot.volumeID, err)
	}

	vol := Volume{
		ID:        boot.volumeID,
		ShareID:   boot.shareID,
		RootID:    boot.rootID,
		UsedSpace: resp.Volume.UsedSpace,
	}
	if resp.Volume.MaxSpace != nil {
		vol.MaxSpace = *resp.Volume.MaxSpace
		vol.HasMaxSpace = true
	}

	return vol, nil
}

// Root returns the decrypted My Files root folder node, bootstrapping the
// volume and root share on the first call.
func (s *Store) Root(ctx context.Context) (Node, error) {

	boot, err := s.ensureBootstrap(ctx)
	if err != nil {
		return Node{}, err
	}

	entry, err := s.GetEntry(ctx, boot.rootID)
	if err != nil {
		return Node{}, err
	}

	return entry.Node, nil
}

// VolumeID returns the primary Drive volume identifier, bootstrapping on the
// first call. Unlike [Store.Volume] it never queries quota.
func (s *Store) VolumeID(ctx context.Context) (string, error) {

	boot, err := s.ensureBootstrap(ctx)
	if err != nil {
		return "", err
	}

	return boot.volumeID, nil
}

// SigningAddress returns the unlocked account address that signs new nodes,
// names, block signatures, and revision manifests on this volume,
// bootstrapping on the first call. Its keyring holds at least one key.
func (s *Store) SigningAddress(ctx context.Context) (account.Address, error) {

	boot, err := s.ensureBootstrap(ctx)
	if err != nil {
		return account.Address{}, err
	}

	if _, err := signingPrimaryKey(boot); err != nil {
		return account.Address{}, err
	}

	return boot.signingAddress, nil
}

// Get returns the decrypted [Node] for id from cache or fetches and decrypts
// it on a miss, collapsing concurrent misses via singleflight.
func (s *Store) Get(ctx context.Context, id string) (Node, error) {

	entry, err := s.GetEntry(ctx, id)
	if err != nil {
		return Node{}, err
	}

	return entry.Node, nil
}

// GetKeys returns the unlocked [*NodeKeys] for id from cache or fetches and
// unlocks the node on a miss.
func (s *Store) GetKeys(ctx context.Context, id string) (*NodeKeys, error) {

	entry, err := s.GetEntry(ctx, id)
	if err != nil {
		return nil, err
	}

	return entry.Keys, nil
}

// GetEntry returns both the decrypted [Node] and unlocked [*NodeKeys] for id.
func (s *Store) GetEntry(ctx context.Context, id string) (*Entry, error) {

	if id == "" {
		return nil, fmt.Errorf("get node: %w", api.ErrNotFound)
	}

	if entry, ok := s.cache.get(id); ok {
		return entry, nil
	}

	boot, err := s.ensureBootstrap(ctx)
	if err != nil {
		return nil, err
	}

	if entry, ok := s.cache.get(id); ok {
		return entry, nil
	}

	return s.loadEntryChain(ctx, boot, id, nil)
}

// Put inserts or updates entry directly in the bounded LRU cache.
func (s *Store) Put(entry *Entry) { s.cache.put(entry) }

// Invalidate removes id from the node cache and child lookup indexes.
func (s *Store) Invalidate(id string) { s.cache.delete(id) }

// CacheLen returns the number of nodes currently held in the LRU cache.
func (s *Store) CacheLen() int { return s.cache.len() }

// CacheCap returns the configured capacity bound of the LRU cache.
func (s *Store) CacheCap() int { return s.cache.cap() }

// VerifyKeys returns the public verification keyring for email, falling back
// to all unlocked account keys when email is empty or unknown.
func (s *Store) VerifyKeys(email string) *pgp.Keyring {
	return s.verifyKeysFor(email, nil)
}

// ensureBootstrap returns the cached [bootstrapState] or performs a single
// deduplicated GET /drive/v2/shares/my-files bootstrap.
func (s *Store) ensureBootstrap(ctx context.Context) (*bootstrapState, error) {

	s.bootMu.RLock()
	boot := s.boot
	s.bootMu.RUnlock()
	if boot != nil {
		return boot, nil
	}

	boot, err := s.bootFlight.DoContext(ctx, bootstrapFlightKey, func() (*bootstrapState, error) {
		s.bootMu.RLock()
		existing := s.boot
		s.bootMu.RUnlock()
		if existing != nil {
			return existing, nil
		}

		flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightTimeout)
		defer cancel()

		return s.runBootstrap(flightCtx)
	})
	if err != nil {
		return nil, fmt.Errorf("bootstrap drive volume: %w", err)
	}

	return boot, nil
}

// runBootstrap fetches MyFiles, unlocks the root share key and root folder,
// caches the root entry, and records the bootstrap state.
func (s *Store) runBootstrap(ctx context.Context) (*bootstrapState, error) {

	resp, err := s.api.MyFiles(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch my-files: %w", err)
	}

	shareParentKR, signingAddr, err := s.shareParentKeys(&resp.Share)
	if err != nil {
		return nil, err
	}

	shareDec, err := s.crypto.DecryptNodeKey(&cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 resp.Share.Key,
		ArmoredPassphrase:          resp.Share.Passphrase,
		ArmoredPassphraseSignature: resp.Share.PassphraseSignature,
		ParentKeys:                 shareParentKR,
		VerifyKeys:                 s.verifyKeysFor(resp.Share.CreatorEmail, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("unlock root share %s: %w", resp.Share.ShareID, err)
	}

	boot := &bootstrapState{
		volumeID:       resp.Volume.VolumeID,
		shareID:        resp.Share.ShareID,
		rootID:         resp.Link.Link.LinkID,
		shareKey:       shareDec.Key,
		signingAddress: signingAddr,
	}

	rootEntry, err := s.decryptDetailsWithParent(&resp.Link, boot.shareKey)
	if err != nil {
		return nil, fmt.Errorf("unlock root folder %s: %w", boot.rootID, err)
	}

	s.cache.put(rootEntry)

	s.bootMu.Lock()
	s.boot = boot
	s.bootMu.Unlock()

	s.logger.DebugContext(
		ctx,
		"bootstrapped drive root",
		slog.String(logKeyVolumeID, boot.volumeID),
		slog.String(logKeyLinkID, boot.rootID),
	)

	return boot, nil
}

// loadEntryChain fetches and decrypts id via singleflight, tracking visited
// ancestors to detect server parent cycles without deadlocking.
func (s *Store) loadEntryChain(
	ctx context.Context,
	boot *bootstrapState,
	id string,
	visited map[string]struct{},
) (*Entry, error) {

	if _, seen := visited[id]; seen {
		return nil, fmt.Errorf("%w: %s", ErrHierarchyLoop, id)
	}

	if entry, ok := s.cache.get(id); ok {
		return entry, nil
	}

	entry, err := s.loadFlight.DoContext(ctx, id, func() (*Entry, error) {
		if cached, ok := s.cache.get(id); ok {
			return cached, nil
		}

		flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightTimeout)
		defer cancel()

		return s.fetchAndDecryptSingle(flightCtx, boot, id, visited)
	})
	if err != nil {
		return nil, fmt.Errorf("load node %s: %w", id, err)
	}

	return entry, nil
}

// fetchAndDecryptSingle loads one link from the server, ensures its parent
// key is available, decrypts the link, and inserts it into the LRU cache.
func (s *Store) fetchAndDecryptSingle(
	ctx context.Context,
	boot *bootstrapState,
	id string,
	visited map[string]struct{},
) (*Entry, error) {

	resp, err := s.api.LoadLinks(ctx, boot.volumeID, []string{id})
	if err != nil {
		return nil, fmt.Errorf("load link %s: %w", id, err)
	}

	detail, ok := findLinkDetail(resp.Links, id)
	if !ok {
		return nil, fmt.Errorf("link %s: %w", id, api.ErrNotFound)
	}

	parentKey, err := s.parentKeyForLink(ctx, boot, &detail.Link, visited)
	if err != nil {
		return nil, err
	}

	entry, err := s.decryptDetailsWithParent(&detail, parentKey)
	if err != nil {
		return nil, err
	}

	s.cache.put(entry)

	return entry, nil
}

// parentKeyForLink returns the unlocked parent decryption key for link,
// walking up to the root share key as needed.
func (s *Store) parentKeyForLink(
	ctx context.Context,
	boot *bootstrapState,
	link *api.LinkInfo,
	visited map[string]struct{},
) (*pgp.Key, error) {

	if link.ParentLinkID == "" || link.LinkID == boot.rootID {
		return boot.shareKey, nil
	}

	nextVisited := make(map[string]struct{}, len(visited)+1)
	for k := range visited {
		nextVisited[k] = struct{}{}
	}

	nextVisited[link.LinkID] = struct{}{}

	parentEntry, err := s.loadEntryChain(ctx, boot, link.ParentLinkID, nextVisited)
	if err != nil {
		return nil, fmt.Errorf("load parent %s of %s: %w", link.ParentLinkID, link.LinkID, err)
	}

	return parentEntry.Keys.Key, nil
}

// decryptDetailsWithParent unlocks a link's node key, decrypts its name and
// optional folder hash key, and constructs a cacheable [Entry].
func (s *Store) decryptDetailsWithParent(detail *api.LinkDetails, parentKey *pgp.Key) (*Entry, error) {

	parentKR := &pgp.Keyring{Keys: []*pgp.Key{parentKey}}
	keyVerifyKR := s.verifyKeysFor(detail.Link.SignatureEmail, parentKey)
	nameVerifyKR := s.verifyKeysFor(detail.Link.NameSignatureEmail, parentKey)

	decKey, err := s.crypto.DecryptNodeKey(&cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 detail.Link.NodeKey,
		ArmoredPassphrase:          detail.Link.NodePassphrase,
		ArmoredPassphraseSignature: detail.Link.NodePassphraseSignature,
		ParentKeys:                 parentKR,
		VerifyKeys:                 keyVerifyKR,
	})
	if err != nil {
		return nil, fmt.Errorf("decrypt node key %s: %w", detail.Link.LinkID, err)
	}

	decName, err := s.crypto.DecryptName(&cryptomodel.DecryptNameInput{
		ArmoredName: detail.Link.Name,
		ParentKeys:  parentKR,
		VerifyKeys:  nameVerifyKR,
	})
	if err != nil {
		return nil, fmt.Errorf("decrypt node name %s: %w", detail.Link.LinkID, err)
	}

	decHash, err := s.decryptFolderHashKey(detail, decKey.Key, keyVerifyKR)
	if err != nil {
		return nil, err
	}

	node := buildNode(detail, &decName, decKey.VerifyErr, decHash.VerifyErr)
	keys := &NodeKeys{
		Key:                  decKey.Key,
		Passphrase:           decKey.Passphrase,
		PassphraseSessionKey: decKey.PassphraseSessionKey,
		HashKey:              decHash.HashKey,
		NameSessionKey:       decName.SessionKey,
	}

	return &Entry{Node: node, Keys: keys}, nil
}

// decryptFolderHashKey unlocks a folder's HMAC-SHA256 NodeHashKey when
// present.
func (s *Store) decryptFolderHashKey(
	detail *api.LinkDetails,
	folderKey *pgp.Key,
	verifyKR *pgp.Keyring,
) (cryptomodel.DecryptedHashKey, error) {

	if detail.Folder == nil || detail.Folder.NodeHashKey == "" {
		return cryptomodel.DecryptedHashKey{}, nil
	}

	decHash, err := s.crypto.DecryptHashKey(detail.Folder.NodeHashKey, folderKey, verifyKR)
	if err != nil {
		return cryptomodel.DecryptedHashKey{}, fmt.Errorf("decrypt hash key %s: %w", detail.Link.LinkID, err)
	}

	return decHash, nil
}

// shareParentKeys resolves the address keyring and signing address owning
// share, falling back to any unlocked address keys.
func (s *Store) shareParentKeys(share *api.ShareInfo) (*pgp.Keyring, account.Address, error) {

	signingAddr, err := s.resolveShareAddress(share)
	if err != nil {
		return nil, account.Address{}, err
	}

	keys := make([]*pgp.Key, 0, len(s.keyrings.Addresses))
	if signingAddr.Keyring != nil {
		keys = append(keys, signingAddr.Keyring.Keys...)
	}

	for _, addr := range s.keyrings.Addresses {
		if addr.ID == signingAddr.ID || addr.Keyring == nil {
			continue
		}

		keys = append(keys, addr.Keyring.Keys...)
	}

	if len(keys) == 0 {
		return nil, account.Address{}, fmt.Errorf("share %s: %w", share.ShareID, account.ErrNoKeysUnlocked)
	}

	return &pgp.Keyring{Keys: keys}, signingAddr, nil
}

// resolveShareAddress selects the unlocked account address matching share's
// AddressID or CreatorEmail, falling back to the primary address.
func (s *Store) resolveShareAddress(share *api.ShareInfo) (account.Address, error) {

	if share.AddressID != "" {
		if addr, ok := s.keyrings.AddressByID(share.AddressID); ok {
			return addr, nil
		}
	}

	if share.CreatorEmail != "" {
		if addr, ok := s.keyrings.AddressByEmail(share.CreatorEmail); ok {
			return addr, nil
		}
	}

	addr, err := s.keyrings.PrimaryAddress()
	if err != nil {
		return account.Address{}, fmt.Errorf("select share address: %w", err)
	}

	return addr, nil
}

// verifyKeysFor returns the public verification keyring for email, falling
// back to all unlocked account keys or parentKey for anonymous signatures.
func (s *Store) verifyKeysFor(email string, parentKey *pgp.Key) *pgp.Keyring {

	if email != "" {
		if addr, ok := s.keyrings.AddressByEmail(email); ok && addr.Keyring != nil {
			return addr.Keyring
		}
	}

	if s.verifyKeys != nil && len(s.verifyKeys.Keys) > 0 {
		return s.verifyKeys
	}

	if parentKey != nil {
		return &pgp.Keyring{Keys: []*pgp.Key{parentKey.Public()}}
	}

	return nil
}

// buildVerifyKeyring collects public keys from every unlocked account address
// and user key.
func buildVerifyKeyring(kr *account.Keyrings) *pgp.Keyring {

	var keys []*pgp.Key
	for _, addr := range kr.Addresses {
		if addr.Keyring == nil {
			continue
		}

		for _, k := range addr.Keyring.Keys {
			keys = append(keys, k.Public())
		}
	}

	if kr.User != nil {
		for _, k := range kr.User.Keys {
			keys = append(keys, k.Public())
		}
	}

	return &pgp.Keyring{Keys: keys}
}

// buildNode converts wire [api.LinkDetails] and decrypted metadata into a
// [Node].
func buildNode(
	detail *api.LinkDetails,
	decName *cryptomodel.DecryptedName,
	keyVerifyErr error,
	hashVerifyErr error,
) Node {

	link := &detail.Link
	node := Node{
		ID:                 link.LinkID,
		ParentID:           link.ParentLinkID,
		Type:               link.Type,
		State:              link.State,
		Name:               decName.Name,
		NameHash:           link.NameHash,
		NameVerifyErr:      decName.VerifyErr,
		KeyVerifyErr:       keyVerifyErr,
		HashKeyVerifyErr:   hashVerifyErr,
		CreateTime:         unixTime(link.CreateTime),
		ModifyTime:         unixTime(link.ModifyTime),
		SignatureEmail:     link.SignatureEmail,
		NameSignatureEmail: link.NameSignatureEmail,
	}

	if link.TrashTime != nil && *link.TrashTime > 0 {
		node.TrashTime = unixTime(*link.TrashTime)
	}

	if detail.Folder != nil {
		node.XAttr = detail.Folder.XAttr
	}

	if detail.File != nil {
		populateFileFields(&node, detail.File)
	}

	return node
}

// populateFileFields copies file and active-revision fields onto node.
func populateFileFields(node *Node, file *api.FileInfo) {

	node.MIMEType = file.MediaType
	node.TotalEncryptedSize = file.TotalEncryptedSize
	node.ContentKeyPacket = file.ContentKeyPacket
	node.ContentKeyPacketSignature = file.ContentKeyPacketSignature

	if file.ActiveRevision != nil {
		node.ActiveRevisionID = file.ActiveRevision.RevisionID
		node.ActiveRevisionEncryptedSize = file.ActiveRevision.EncryptedSize
		node.XAttr = file.ActiveRevision.XAttr
	}
}

// findLinkDetail finds the link matching id in links.
func findLinkDetail(links []api.LinkDetails, id string) (api.LinkDetails, bool) {

	for i := range links {
		if links[i].Link.LinkID == id {
			return links[i], true
		}
	}

	return api.LinkDetails{}, false
}

// unixTime converts a positive Unix timestamp in seconds to UTC [time.Time].
func unixTime(sec int64) time.Time {

	if sec <= 0 {
		return time.Time{}
	}

	return time.Unix(sec, 0).UTC()
}
