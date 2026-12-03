package drivetest

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/pgp"
)

// Server is an in-memory fake Proton Drive v2 server for offline testing.
// It is safe for concurrent use.
type Server struct {
	// httpServer is the backing httptest server.
	httpServer *httptest.Server
	// strict enables Proton-compatible cryptographic and protocol checks.
	strict bool
	// verifierKeyring verifies ManifestSignature values in strict mode.
	verifierKeyring *pgp.Keyring
	// volumeID is the default Drive volume identifier.
	volumeID string
	// shareID is the default root share identifier.
	shareID string
	// rootLinkID is the default root folder link identifier.
	rootLinkID string
	// maxSpace is the reported volume storage quota in bytes.
	maxSpace int64
	// driveRequirements is echoed in x-pm-drive-requirements when set.
	driveRequirements string
	// pageSize is the maximum items per ListChildren page.
	pageSize int

	// mu protects all mutable in-memory server state.
	mu sync.Mutex
	// nextID generates unique link, revision, block token, and event IDs.
	nextID int64
	// usedSpace tracks committed encrypted bytes on the volume.
	usedSpace int64
	// nodes maps LinkID to its nodeRecord.
	nodes map[string]*nodeRecord
	// targets maps storage tokens to their uploadTarget.
	targets map[string]uploadTarget
	// events stores recorded volume events in chronological order.
	events []api.EventItem
	// expiredCursors holds event cursors that trigger Refresh: true.
	expiredCursors map[string]bool
	// faults holds queued fault injection rules evaluated in order.
	faults []*Fault
	// requests records every incoming HTTP request.
	requests []RequestLog
	// auth holds optional SRP account and session state.
	auth *authState
	// rootShare holds optional encrypted root ShareInfo populated by
	// ConfigureAccount.
	rootShare *api.ShareInfo
	// xattrValidator optionally runs additional XAttr checks in strict mode.
	xattrValidator func(linkID, xattr string) error
}

const (
	// defaultVolumeID is the fake volume ID used when Config.VolumeID is empty.
	defaultVolumeID = "vol-1"
	// defaultShareID is the fake root share ID when Config.ShareID is empty.
	defaultShareID = "share-1"
	// defaultRootLinkID is the fake root folder ID when Config.RootLinkID is empty.
	defaultRootLinkID = "root-1"
	// defaultMaxSpace is the default fake volume quota (10 GiB).
	defaultMaxSpace int64 = 10 << 30
	// defaultPageSize is the default ListChildren page size.
	defaultPageSize = 100
	// headerDriveRequirements is the canonical x-pm-drive-requirements name.
	headerDriveRequirements = "X-Pm-Drive-Requirements"
	// headerAppVersion is the canonical x-pm-appversion header name.
	headerAppVersion = "X-Pm-Appversion"
	// headerUID is the canonical x-pm-uid header name.
	headerUID = "X-Pm-Uid"
	// headerStorageToken is the canonical pm-storage-token header name.
	//nolint:gosec // G101: HTTP header name, not a credential
	headerStorageToken = "Pm-Storage-Token"
	// routeSegEvents is the events path segment name.
	routeSegEvents = "events"
	// routeSegRevisions is the revisions path segment name.
	routeSegRevisions = "revisions"
	// routePartsTwo matches /drive/v2/volumes/{vol}/{resource}.
	routePartsTwo = 2
	// routePartsThree matches /drive/v2/volumes/{vol}/{resource}/{id}.
	routePartsThree = 3
	// routePartsFour matches /drive/v2/volumes/{vol}/{resource}/{id}/{sub}.
	routePartsFour = 4
	// routePartsFive matches .../files/{id}/revisions/{revID}.
	routePartsFive = 5
	// routePartsSix matches .../links/{id}/revisions/{revID}/verification.
	routePartsSix = 6
	// errMsgLinkNotFound is returned on missing link lookups.
	errMsgLinkNotFound = "link does not exist"
	// errMsgOutdatedApp is Proton's message for Code 2000 on a request
	// shape the API no longer accepts.
	errMsgOutdatedApp = "You might be using an outdated app, please update and try again"
	// initialEventCursor is the cursor before any volume events occur.
	initialEventCursor = "ev-0"
)

// New starts a new fake Proton Drive [Server] configured by cfg. A nil cfg
// uses defaults with strict mode enabled. Call Close when finished.
func New(cfg *Config) *Server {

	var c Config
	if cfg != nil {
		c = *cfg
	}

	volumeID := nonEmptyOr(c.VolumeID, defaultVolumeID)
	shareID := nonEmptyOr(c.ShareID, defaultShareID)
	rootLinkID := nonEmptyOr(c.RootLinkID, defaultRootLinkID)

	maxSpace := c.MaxSpace
	if maxSpace <= 0 {
		maxSpace = defaultMaxSpace
	}

	pageSize := c.PageSize
	if pageSize <= 0 {
		pageSize = defaultPageSize
	}

	nowSec := time.Now().Unix()
	root := &nodeRecord{
		link: api.LinkInfo{
			LinkID:     rootLinkID,
			Type:       api.LinkTypeFolder,
			State:      api.LinkStateActive,
			CreateTime: nowSec,
			ModifyTime: nowSec,
		},
		folder: &api.FolderInfo{},
	}

	srv := &Server{
		strict:            !c.DisableStrict,
		verifierKeyring:   c.VerifierKeyring,
		volumeID:          volumeID,
		shareID:           shareID,
		rootLinkID:        rootLinkID,
		maxSpace:          maxSpace,
		driveRequirements: c.DriveRequirements,
		pageSize:          pageSize,
		nodes:             map[string]*nodeRecord{rootLinkID: root},
		targets:           make(map[string]uploadTarget),
		expiredCursors:    make(map[string]bool),
	}

	srv.httpServer = httptest.NewServer(srv)

	return srv
}

// URL returns the base URL of the running fake server.
func (s *Server) URL() string { return s.httpServer.URL }

// Close shuts down the fake HTTP server and closes any idle client
// connections held by its default HTTP transport.
func (s *Server) Close() {

	s.httpServer.Client().CloseIdleConnections()
	s.httpServer.Close()
}

// VolumeID returns the server's primary Drive volume identifier.
func (s *Server) VolumeID() string { return s.volumeID }

// RootLinkID returns the server's root folder link identifier.
func (s *Server) RootLinkID() string { return s.rootLinkID }

// Client returns an [*api.Client] preconfigured to talk to s, preserving
// any fields set in cfg (except BaseURL and HTTPClient when nil).
func (s *Server) Client(cfg *api.ClientConfig) *api.Client {

	var c api.ClientConfig
	if cfg != nil {
		c = *cfg
	}

	if c.BaseURL == "" {
		c.BaseURL = s.URL()
	}

	if c.HTTPClient == nil {
		c.HTTPClient = s.httpServer.Client()
	}

	return api.NewClient(&c)
}

// AddFault appends f to the server's fault injection list.
func (s *Server) AddFault(f *Fault) {

	if f == nil {
		return
	}

	s.mu.Lock()
	copied := *f
	s.faults = append(s.faults, &copied)
	s.mu.Unlock()
}

// ResetFaults clears all configured fault injection rules.
func (s *Server) ResetFaults() {

	s.mu.Lock()
	s.faults = nil
	s.mu.Unlock()
}

// ExpireCursor marks eventID as expired so Events(volumeID, eventID)
// responds with Refresh: true.
func (s *Server) ExpireCursor(eventID string) {

	s.mu.Lock()
	s.expiredCursors[eventID] = true
	s.mu.Unlock()
}

// Requests returns a copy of all HTTP requests observed by s so far.
func (s *Server) Requests() []RequestLog {

	s.mu.Lock()
	out := make([]RequestLog, len(s.requests))
	copy(out, s.requests)
	s.mu.Unlock()

	return out
}

// ResetRequests clears the recorded HTTP request log on s.
func (s *Server) ResetRequests() {

	s.mu.Lock()
	s.requests = nil
	s.mu.Unlock()
}

// SetNodeNameHash overwrites the stored NameHash for linkID, allowing tests
// to simulate legacy or mismatched server hashes (such as rclone#9622).
// It reports whether linkID existed on s.
func (s *Server) SetNodeNameHash(linkID, nameHash string) bool {

	s.mu.Lock()
	defer s.mu.Unlock()

	node, ok := s.nodes[linkID]
	if !ok {
		return false
	}

	node.link.NameHash = nameHash

	return true
}

// SetRevisionXAttr overwrites the armored XAttr on linkID's revision revID
// (or its active revision when revID is empty). It reports whether the
// revision existed on s.
func (s *Server) SetRevisionXAttr(linkID, revID, xattr string) bool {

	s.mu.Lock()
	defer s.mu.Unlock()

	node, ok := s.nodes[linkID]
	if !ok {
		return false
	}

	if revID == "" {
		revID = node.activeRevID
	}

	rev := node.revisions[revID]
	if rev == nil {
		return false
	}

	rev.xattr = xattr

	return true
}

// CorruptBlock flips the first byte of blockIndex's stored ciphertext on
// linkID's revision revID (or active revision when revID is empty). It
// reports whether the block existed and was modified.
func (s *Server) CorruptBlock(linkID, revID string, blockIndex int) bool {

	s.mu.Lock()
	defer s.mu.Unlock()

	node, ok := s.nodes[linkID]
	if !ok {
		return false
	}

	if revID == "" {
		revID = node.activeRevID
	}

	rev := node.revisions[revID]
	if rev == nil {
		return false
	}

	blk := rev.blocks[blockIndex]
	if blk == nil || !blk.uploaded || len(blk.ciphertext) == 0 {
		return false
	}

	blk.ciphertext[0] ^= 0xff

	return true
}

// SetXAttrValidator installs an optional extra XAttr validator checked in
// strict mode on revision commits. Passing nil clears it.
func (s *Server) SetXAttrValidator(fn func(linkID, xattr string) error) {

	s.mu.Lock()
	s.xattrValidator = fn
	s.mu.Unlock()
}

// ServeHTTP records the request, applies any matching [Fault], and routes
// the request to the appropriate Proton Drive v2 or storage handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {

	s.recordRequest(r)

	if s.driveRequirements != "" {
		w.Header().Set(headerDriveRequirements, s.driveRequirements)
	}

	if fault, ok := s.matchFault(r.Method, r.URL.Path); ok {
		applyFault(w, &fault)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/storage/blocks/") {
		s.routeStorage(w, r)
		return
	}

	if s.routeAuth(w, r) {
		return
	}

	if !s.requireSession(w, r) {
		return
	}

	s.routeAPI(w, r)
}

// recordRequest appends r's metadata to s.requests.
func (s *Server) recordRequest(r *http.Request) {

	entry := RequestLog{
		Method:       r.Method,
		Path:         r.URL.Path,
		RawQuery:     r.URL.RawQuery,
		AppVersion:   r.Header.Get(headerAppVersion),
		UID:          r.Header.Get(headerUID),
		AuthHeader:   r.Header.Get("Authorization"),
		StorageToken: r.Header.Get(headerStorageToken),
	}

	s.mu.Lock()
	s.requests = append(s.requests, entry)
	s.mu.Unlock()
}

// matchFault returns and decrements the first active fault matching method
// and path.
func (s *Server) matchFault(method, path string) (Fault, bool) {

	s.mu.Lock()
	defer s.mu.Unlock()

	for i, f := range s.faults {
		if !faultMatches(f, method, path) {
			continue
		}

		matched := *f
		if f.Remaining > 0 {
			f.Remaining--
			if f.Remaining == 0 {
				s.faults = append(s.faults[:i], s.faults[i+1:]...)
			}
		}

		return matched, true
	}

	return Fault{}, false
}

// faultMatches reports whether f applies to method and path.
func faultMatches(f *Fault, method, path string) bool {

	if f.Method != "" && f.Method != method {
		return false
	}

	if f.PathPrefix != "" && !strings.HasPrefix(path, f.PathPrefix) {
		return false
	}

	return true
}

// applyFault executes fault against w.
func applyFault(w http.ResponseWriter, fault *Fault) {

	if fault.RetryAfter != "" {
		w.Header().Set("Retry-After", fault.RetryAfter)
	}

	switch fault.Kind {
	case FaultDropConnection:
		dropConnection(w)
	case FaultStatus:
		writeFaultStatus(w, fault)
	case FaultAPIError:
		writeFaultAPIError(w, fault)
	default:
		http.Error(w, "unknown fault kind", http.StatusInternalServerError)
	}
}

// dropConnection hijacks and closes the client's TCP connection without
// writing a response.
func dropConnection(w http.ResponseWriter) {

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}

	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}

	//nolint:errcheck,gosec // G104: intentionally dropping TCP connection
	conn.Close()
}

// writeFaultStatus writes an HTTP status fault response.
func writeFaultStatus(w http.ResponseWriter, fault *Fault) {

	status := fault.Status
	if status == 0 {
		status = http.StatusBadGateway
	}

	msg := nonEmptyOr(fault.Message, http.StatusText(status))
	writeError(w, status, fault.Code, msg, fault.Details)
}

// writeFaultAPIError writes a Proton API error fault response.
func writeFaultAPIError(w http.ResponseWriter, fault *Fault) {

	status := fault.Status
	if status == 0 {
		status = http.StatusUnprocessableEntity
	}

	writeError(w, status, fault.Code, fault.Message, fault.Details)
}

// routeAPI dispatches non-storage Proton Drive API routes.
func (s *Server) routeAPI(w http.ResponseWriter, r *http.Request) {

	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/drive/v2/shares/my-files":
		s.handleMyFiles(w)
	case r.Method == http.MethodPost && path == "/drive/blocks":
		s.handleRequestBlocks(w, r)
	case strings.HasPrefix(path, "/drive/volumes/"):
		s.routeV1Volume(w, r)
	case strings.HasPrefix(path, "/drive/v2/volumes/"):
		s.routeV2Volume(w, r)
	default:
		writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
	}
}

// routeV1Volume dispatches /drive/volumes/{volumeID}[/events/latest].
func (s *Server) routeV1Volume(w http.ResponseWriter, r *http.Request) {

	trimmed := strings.TrimPrefix(r.URL.Path, "/drive/volumes/")
	parts := strings.Split(trimmed, "/")

	if r.Method == http.MethodGet && len(parts) == 1 {
		s.handleVolume(w, parts[0])
		return
	}

	if r.Method == http.MethodGet && len(parts) == routePartsThree &&
		parts[1] == routeSegEvents && parts[2] == "latest" {
		s.handleLatestEvent(w, parts[0])
		return
	}

	writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
}

// routeV2Volume dispatches /drive/v2/volumes/{volumeID}/... routes.
func (s *Server) routeV2Volume(w http.ResponseWriter, r *http.Request) {

	trimmed := strings.TrimPrefix(r.URL.Path, "/drive/v2/volumes/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < routePartsTwo {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
		return
	}

	if parts[0] != s.volumeID {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "volume does not exist", nil)
		return
	}

	s.dispatchV2Resource(w, r, parts)
}

// dispatchV2Resource routes by the resource segment after the volume ID.
func (s *Server) dispatchV2Resource(w http.ResponseWriter, r *http.Request, parts []string) {

	switch parts[1] {
	case "links":
		s.routeV2Links(w, r, parts)
	case "folders":
		s.routeV2Folders(w, r, parts)
	case "files":
		s.routeV2Files(w, r, parts)
	case "delete_multiple":
		s.handleDeleteMultiple(w, r)
	case "trash_multiple":
		s.handleTrashMultiple(w, r)
	case routeSegEvents:
		if len(parts) == routePartsThree && r.Method == http.MethodGet {
			s.handleEvents(w, parts[2])
			return
		}

		writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
	default:
		writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
	}
}

// routeV2Links dispatches /drive/v2/volumes/{vol}/links/... endpoints.
func (s *Server) routeV2Links(w http.ResponseWriter, r *http.Request, parts []string) {

	if len(parts) == routePartsTwo && r.Method == http.MethodPost {
		s.handleLoadLinks(w, r)
		return
	}

	if len(parts) == routePartsFour {
		s.routeV2LinkAction(w, r, parts[2], parts[3])
		return
	}

	if len(parts) == routePartsSix && parts[3] == routeSegRevisions &&
		parts[5] == "verification" && r.Method == http.MethodGet {
		s.handleVerification(w, parts[2], parts[4])
		return
	}

	writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
}

// routeV2LinkAction dispatches single-link actions (checkAvailableHashes,
// rename, move).
func (s *Server) routeV2LinkAction(w http.ResponseWriter, r *http.Request, linkID, action string) {

	switch action {
	case "checkAvailableHashes":
		if r.Method == http.MethodPost {
			s.handleCheckHashes(w, r, linkID)
			return
		}
	case "rename":
		if r.Method == http.MethodPut {
			s.handleRenameLink(w, r, linkID)
			return
		}
	case "move":
		if r.Method == http.MethodPut {
			s.handleMoveLink(w, r, linkID)
			return
		}
	default:
	}

	writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
}

// routeV2Folders dispatches /drive/v2/volumes/{vol}/folders/... endpoints.
func (s *Server) routeV2Folders(w http.ResponseWriter, r *http.Request, parts []string) {

	if len(parts) == routePartsTwo && r.Method == http.MethodPost {
		s.handleCreateFolder(w, r)
		return
	}

	if len(parts) == routePartsFour && parts[3] == "children" && r.Method == http.MethodGet {
		s.handleListChildren(w, r, parts[2])
		return
	}

	writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
}

// routeV2Files dispatches /drive/v2/volumes/{vol}/files/... endpoints.
func (s *Server) routeV2Files(w http.ResponseWriter, r *http.Request, parts []string) {

	if len(parts) == routePartsTwo && r.Method == http.MethodPost {
		s.handleCreateFile(w, r)
		return
	}

	if len(parts) == routePartsFour && parts[3] == routeSegRevisions && r.Method == http.MethodPost {
		s.handleCreateRevision(w, r, parts[2])
		return
	}

	if len(parts) == routePartsFive && parts[3] == routeSegRevisions {
		s.routeV2RevisionItem(w, r, parts[2], parts[4])
		return
	}

	writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
}

// routeV2RevisionItem dispatches PUT/GET/DELETE on a single revision.
func (s *Server) routeV2RevisionItem(w http.ResponseWriter, r *http.Request, linkID, revID string) {

	switch r.Method {
	case http.MethodPut:
		s.handleCommitRevision(w, r, linkID, revID)
	case http.MethodGet:
		s.handleGetRevision(w, r, linkID, revID)
	case http.MethodDelete:
		s.handleDeleteRevision(w, linkID, revID)
	default:
		writeError(w, http.StatusNotFound, api.CodeNotExists, "route not found", nil)
	}
}

// routeStorage dispatches /storage/blocks/{token} uploads and downloads.
func (s *Server) routeStorage(w http.ResponseWriter, r *http.Request) {

	token := strings.TrimPrefix(r.URL.Path, "/storage/blocks/")
	if token == "" || strings.Contains(token, "/") {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "block not found", nil)
		return
	}

	if r.Header.Get(headerStorageToken) != token {
		writeError(w, http.StatusUnauthorized, api.CodeNotEnoughPermissions, "invalid storage token", nil)
		return
	}

	switch r.Method {
	case http.MethodPost:
		s.handleStorageUpload(w, r, token)
	case http.MethodGet:
		s.handleStorageDownload(w, token)
	default:
		writeError(w, http.StatusMethodNotAllowed, api.CodeInvalidValue, "method not allowed", nil)
	}
}

// nextIDLocked allocates a monotonic prefixed identifier while s.mu is held.
func (s *Server) nextIDLocked(prefix string) string {

	s.nextID++
	return prefix + "-" + strconv.FormatInt(s.nextID, 10)
}

// appendEventLocked records a volume event while s.mu is held.
func (s *Server) appendEventLocked(eventType api.EventType, node *nodeRecord) {

	ev := api.EventItem{
		EventID:   s.nextIDLocked("ev"),
		EventType: eventType,
		Link: api.EventLinkData{
			LinkID:       node.link.LinkID,
			ParentLinkID: node.link.ParentLinkID,
			IsTrashed:    node.link.State == api.LinkStateTrashed,
		},
	}
	s.events = append(s.events, ev)
}

// findByParentAndHashLocked returns any non-deleted, non-trashed child of
// parentID whose NameHash equals hash.
func (s *Server) findByParentAndHashLocked(parentID, hash string) *nodeRecord {

	if hash == "" {
		return nil
	}

	for _, node := range s.nodes {
		if node.link.ParentLinkID != parentID || node.link.NameHash != hash {
			continue
		}

		if node.link.State == api.LinkStateTrashed || node.link.State == api.LinkStateDeleted {
			continue
		}

		return node
	}

	return nil
}

// linkDetailsOf builds an [api.LinkDetails] snapshot for node.
func linkDetailsOf(node *nodeRecord) api.LinkDetails {

	details := api.LinkDetails{
		Link: node.link,
	}

	if node.link.Type == api.LinkTypeFolder && node.folder != nil {
		cp := *node.folder
		details.Folder = &cp

		return details
	}

	if node.link.Type == api.LinkTypeFile {
		fileInfo := &api.FileInfo{
			ContentKeyPacket:          node.contentKeyPacket,
			ContentKeyPacketSignature: node.contentKeyPacketSig,
			MediaType:                 node.mediaType,
		}
		if rev := node.revisions[node.activeRevID]; rev != nil {
			fileInfo.TotalEncryptedSize = rev.encryptedSize
			fileInfo.ActiveRevision = &api.ActiveRevisionInfo{
				RevisionID:        rev.id,
				CreateTime:        rev.createTime,
				EncryptedSize:     rev.encryptedSize,
				ChecksumVerified:  rev.checksumVerified,
				ManifestSignature: rev.manifestSignature,
				XAttr:             rev.xattr,
				SignatureEmail:    rev.signatureEmail,
			}
		}

		details.File = fileInfo
	}

	return details
}

// nonEmptyOr returns value when non-empty, otherwise fallback.
func nonEmptyOr(value, fallback string) string {

	if value != "" {
		return value
	}

	return fallback
}

// randomVerificationCode generates 32 cryptographic random bytes for a draft
// revision's verifier challenge.
func randomVerificationCode() ([verifierTokenLen]byte, error) {

	var code [verifierTokenLen]byte
	if _, err := rand.Read(code[:]); err != nil {
		return code, fmt.Errorf("generate verification code: %w", err)
	}

	return code, nil
}
