package drivetest

import (
	"net/http"
	"slices"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// handleMyFiles serves GET /drive/v2/shares/my-files.
func (s *Server) handleMyFiles(w http.ResponseWriter) {

	s.mu.Lock()
	root := s.nodes[s.rootLinkID]
	share := api.ShareInfo{
		ShareID:      s.shareID,
		CreatorEmail: "test@proton.me",
		AddressID:    "addr-1",
	}
	if s.rootShare != nil {
		share = *s.rootShare
	}

	resp := api.MyFilesResponse{
		Volume: api.VolumeSummary{
			VolumeID:  s.volumeID,
			UsedSpace: s.usedSpace,
		},
		Share: share,
		Link:  linkDetailsOf(root),
	}
	s.mu.Unlock()

	writeOK(w, api.CodeOK, resp)
}

// handleVolume serves GET /drive/volumes/{volumeID}.
func (s *Server) handleVolume(w http.ResponseWriter, volumeID string) {

	if volumeID != s.volumeID {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "volume does not exist", nil)
		return
	}

	s.mu.Lock()
	maxSpace := s.maxSpace
	resp := api.VolumeResponse{
		Volume: api.VolumeInfo{
			VolumeID:  s.volumeID,
			UsedSpace: s.usedSpace,
			MaxSpace:  &maxSpace,
			State:     1,
			Type:      1,
			Share: api.ShareReference{
				ShareID: s.shareID,
				LinkID:  s.rootLinkID,
			},
		},
	}
	s.mu.Unlock()

	writeOK(w, api.CodeOK, resp)
}

// handleLoadLinks serves POST /drive/v2/volumes/{volumeID}/links.
func (s *Server) handleLoadLinks(w http.ResponseWriter, r *http.Request) {

	var req api.LinkIDsRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	s.mu.Lock()
	links := make([]api.LinkDetails, 0, len(req.LinkIDs))
	for _, id := range req.LinkIDs {
		node, ok := s.nodes[id]
		if !ok || node.link.State == api.LinkStateDeleted {
			continue
		}

		links = append(links, linkDetailsOf(node))
	}

	s.mu.Unlock()

	writeOK(w, api.CodeOK, api.LoadLinksResponse{Links: links})
}

// handleListChildren serves GET /drive/v2/volumes/{vol}/folders/{id}/children.
func (s *Server) handleListChildren(w http.ResponseWriter, r *http.Request, folderID string) {

	params := api.ListChildrenParams{
		FoldersOnly: r.URL.Query().Get("FoldersOnly") == "1",
		AnchorID:    r.URL.Query().Get("AnchorID"),
	}

	childIDs, ok := s.activeChildren(folderID, params)
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "folder does not exist", nil)
		return
	}

	page, nextAnchor, more := sliceChildrenPage(childIDs, params.AnchorID, s.pageSize)

	writeOK(w, api.CodeOK, api.ListChildrenResponse{
		LinkIDs:  page,
		AnchorID: nextAnchor,
		More:     more,
	})
}

// activeChildren returns sorted active child link IDs under folderID.
func (s *Server) activeChildren(folderID string, params api.ListChildrenParams) ([]string, bool) {

	s.mu.Lock()
	defer s.mu.Unlock()

	parent, ok := s.nodes[folderID]
	if !ok || parent.link.State == api.LinkStateDeleted {
		return nil, false
	}

	var childIDs []string
	for _, node := range s.nodes {
		if node.link.ParentLinkID != folderID || node.link.State != api.LinkStateActive {
			continue
		}

		if params.FoldersOnly && node.link.Type != api.LinkTypeFolder {
			continue
		}

		childIDs = append(childIDs, node.link.LinkID)
	}

	slices.Sort(childIDs)

	return childIDs, true
}

// sliceChildrenPage slices sorted child IDs starting after anchorID.
func sliceChildrenPage(childIDs []string, anchorID string, pageSize int) ([]string, string, bool) {

	start := 0
	if anchorID != "" {
		if idx := slices.Index(childIDs, anchorID); idx >= 0 {
			start = idx + 1
		}
	}

	remaining := childIDs[start:]
	if len(remaining) <= pageSize {
		return remaining, "", false
	}

	page := remaining[:pageSize]

	return page, page[len(page)-1], true
}

// handleCreateFolder serves POST /drive/v2/volumes/{volumeID}/folders.
func (s *Server) handleCreateFolder(w http.ResponseWriter, r *http.Request) {

	var req api.CreateFolderRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	if s.strict {
		if err := validateXAttr(req.XAttr); err != nil {
			writeError(w, http.StatusUnprocessableEntity, api.CodeUnprocessableEntity, err.Error(), nil)
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.isActiveFolderLocked(req.ParentLinkID) {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "parent folder does not exist", nil)
		return
	}

	if existing := s.findByParentAndHashLocked(req.ParentLinkID, req.Hash); existing != nil {
		writeConflict(w, http.StatusUnprocessableEntity, existing)
		return
	}

	nowSec := time.Now().Unix()
	linkID := s.nextIDLocked("folder")
	node := &nodeRecord{
		link: api.LinkInfo{
			LinkID:                  linkID,
			Type:                    api.LinkTypeFolder,
			ParentLinkID:            req.ParentLinkID,
			State:                   api.LinkStateActive,
			CreateTime:              nowSec,
			ModifyTime:              nowSec,
			Name:                    req.Name,
			NameHash:                req.Hash,
			NodeKey:                 req.NodeKey,
			NodePassphrase:          req.NodePassphrase,
			NodePassphraseSignature: req.NodePassphraseSignature,
			SignatureEmail:          req.SignatureEmail,
			NameSignatureEmail:      req.SignatureEmail,
		},
		folder: &api.FolderInfo{
			NodeHashKey: req.NodeHashKey,
			XAttr:       req.XAttr,
		},
	}

	s.nodes[linkID] = node
	s.appendEventLocked(api.EventTypeCreate, node)

	writeOK(w, api.CodeOK, api.CreateFolderResponse{
		Folder: api.FolderIDInfo{ID: linkID},
	})
}

// handleCheckHashes serves the v2 checkAvailableHashes endpoint.
func (s *Server) handleCheckHashes(w http.ResponseWriter, r *http.Request, parentID string) {

	var req api.CheckHashesRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.nodes[parentID]; !ok {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "parent does not exist", nil)
		return
	}

	available := make([]string, 0, len(req.Hashes))
	pending := make([]api.PendingHash, 0)

	for _, hash := range req.Hashes {
		existing := s.findByParentAndHashLocked(parentID, hash)
		if existing == nil {
			available = append(available, hash)
			continue
		}

		if existing.link.State == api.LinkStateDraft && !slices.Contains(req.ClientUID, existing.draftClientUID) {
			pending = append(pending, api.PendingHash{
				Hash:       hash,
				LinkID:     existing.link.LinkID,
				RevisionID: existing.draftRevID,
				ClientUID:  existing.draftClientUID,
			})
		}
	}

	writeOK(w, api.CodeOK, api.AvailableHashesResponse{
		AvailableHashes: available,
		PendingHashes:   pending,
	})
}

// handleDeleteMultiple serves POST /drive/v2/volumes/{vol}/delete_multiple.
func (s *Server) handleDeleteMultiple(w http.ResponseWriter, r *http.Request) {

	var req api.LinkIDsRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	s.mu.Lock()
	responses := make([]api.LinkResponseItem, 0, len(req.LinkIDs))
	for _, id := range req.LinkIDs {
		node, ok := s.nodes[id]
		if !ok || node.link.State == api.LinkStateDeleted {
			responses = append(responses, missingLinkResponse(id))
			continue
		}

		node.link.State = api.LinkStateDeleted
		s.appendEventLocked(api.EventTypeDelete, node)
		responses = append(responses, okLinkResponse(id))
	}

	s.mu.Unlock()

	writeOK(w, api.CodeOKMany, api.MultiLinkResponse{Responses: responses})
}

// handleTrashMultiple serves POST /drive/v2/volumes/{vol}/trash_multiple.
func (s *Server) handleTrashMultiple(w http.ResponseWriter, r *http.Request) {

	var req api.LinkIDsRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	nowSec := time.Now().Unix()

	s.mu.Lock()
	responses := make([]api.LinkResponseItem, 0, len(req.LinkIDs))
	for _, id := range req.LinkIDs {
		node, ok := s.nodes[id]
		if !ok || node.link.State == api.LinkStateDeleted {
			responses = append(responses, missingLinkResponse(id))
			continue
		}

		node.link.State = api.LinkStateTrashed
		trashTime := nowSec
		node.link.TrashTime = &trashTime
		s.appendEventLocked(api.EventTypeUpdateMetadata, node)
		responses = append(responses, okLinkResponse(id))
	}

	s.mu.Unlock()

	writeOK(w, api.CodeOKMany, api.MultiLinkResponse{Responses: responses})
}

// handleRenameLink serves PUT /drive/v2/volumes/{vol}/links/{id}/rename.
func (s *Server) handleRenameLink(w http.ResponseWriter, r *http.Request, linkID string) {

	var req api.RenameLinkRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	if err := s.validateRenameRequest(&req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, api.CodeInvalidValue, err.Error(), nil)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	node, ok := s.nodes[linkID]
	if !ok || node.link.State != api.LinkStateActive {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, errMsgLinkNotFound, nil)
		return
	}

	if req.OriginalHash != "" && node.link.NameHash != req.OriginalHash {
		writeError(w, http.StatusUnprocessableEntity, api.CodeInvalidRequirements, "original hash mismatch", nil)
		return
	}

	if existing := s.findByParentAndHashLocked(node.link.ParentLinkID, req.Hash); existing != nil &&
		existing.link.LinkID != linkID {
		writeConflict(w, http.StatusUnprocessableEntity, existing)
		return
	}

	node.link.Name = req.Name
	node.link.NameHash = req.Hash
	node.link.NameSignatureEmail = req.NameSignatureEmail
	node.link.ModifyTime = time.Now().Unix()
	s.appendEventLocked(api.EventTypeUpdateMetadata, node)

	writeOK(w, api.CodeOK, nil)
}

// handleMoveLink serves PUT /drive/v2/volumes/{vol}/links/{id}/move.
//
// Like Proton, it takes NodePassphraseSignature and SignatureEmail if and
// only if the node has no key author yet (an anonymous upload), and answers
// 422 Code=2000 otherwise.
func (s *Server) handleMoveLink(w http.ResponseWriter, r *http.Request, linkID string) {

	var req api.MoveLinkRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	if err := s.validateMoveRequest(&req); err != nil {
		writeError(w, http.StatusUnprocessableEntity, api.CodeInvalidValue, err.Error(), nil)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	node, ok := s.nodes[linkID]
	if !ok || node.link.State != api.LinkStateActive {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, errMsgLinkNotFound, nil)
		return
	}

	if !s.isActiveFolderLocked(req.ParentLinkID) {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "destination folder does not exist", nil)
		return
	}

	if msg := moveRequirementsViolation(node, &req); msg != "" {
		writeError(w, http.StatusUnprocessableEntity, api.CodeInvalidRequirements, msg, nil)
		return
	}

	if existing := s.findByParentAndHashLocked(req.ParentLinkID, req.Hash); existing != nil &&
		existing.link.LinkID != linkID {
		writeConflict(w, http.StatusUnprocessableEntity, existing)
		return
	}

	applyMoveFields(node, &req)
	s.appendEventLocked(api.EventTypeUpdateMetadata, node)

	writeOK(w, api.CodeOK, nil)
}

// handleLatestEvent serves GET /drive/volumes/{volumeID}/events/latest.
func (s *Server) handleLatestEvent(w http.ResponseWriter, volumeID string) {

	if volumeID != s.volumeID {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "volume does not exist", nil)
		return
	}

	s.mu.Lock()
	latest := s.latestEventIDLocked()
	s.mu.Unlock()

	writeOK(w, api.CodeOK, api.LatestEventResponse{EventID: latest})
}

// handleEvents serves GET /drive/v2/volumes/{vol}/events/{eventID}.
func (s *Server) handleEvents(w http.ResponseWriter, cursor string) {

	s.mu.Lock()
	defer s.mu.Unlock()

	latest := s.latestEventIDLocked()
	start, expired := s.resolveEventCursorLocked(cursor)
	if expired {
		writeOK(w, api.CodeOK, api.EventsResponse{
			Events:  []api.EventItem{},
			EventID: latest,
			Refresh: true,
		})

		return
	}

	out := make([]api.EventItem, len(s.events)-start)
	copy(out, s.events[start:])

	writeOK(w, api.CodeOK, api.EventsResponse{
		Events:  out,
		EventID: latest,
	})
}

// isActiveFolderLocked reports whether id refers to an active folder node.
func (s *Server) isActiveFolderLocked(id string) bool {

	node, ok := s.nodes[id]
	return ok && node.link.State == api.LinkStateActive && node.link.Type == api.LinkTypeFolder
}

// latestEventIDLocked returns the newest event ID or initialEventCursor.
func (s *Server) latestEventIDLocked() string {

	if len(s.events) == 0 {
		return initialEventCursor
	}

	return s.events[len(s.events)-1].EventID
}

// resolveEventCursorLocked returns the starting slice index for cursor or
// reports expired=true when a full refresh is required.
func (s *Server) resolveEventCursorLocked(cursor string) (int, bool) {

	if s.expiredCursors[cursor] {
		return 0, true
	}

	if cursor == initialEventCursor {
		return 0, false
	}

	for i, ev := range s.events {
		if ev.EventID == cursor {
			return i + 1, false
		}
	}

	return 0, true
}

// validateRenamePayload checks strict-mode name and hash formatting for
// RenameLink requests.
func validateRenamePayload(req *api.RenameLinkRequest) error {

	if err := validateArmoredPGPMessage("Name", req.Name); err != nil {
		return err
	}

	return validateNameHash(req.Hash)
}

// hasConfiguredAccount reports whether ConfigureAccount populated real
// OpenPGP key material on s.
func (s *Server) hasConfiguredAccount() bool {

	s.mu.Lock()
	ok := s.rootShare != nil
	s.mu.Unlock()

	return ok
}

// validateRenameRequest runs strict rename payload validation when strict
// mode and a configured account are active.
func (s *Server) validateRenameRequest(req *api.RenameLinkRequest) error {

	if !s.strict || !s.hasConfiguredAccount() {
		return nil
	}

	return validateRenamePayload(req)
}

// validateMoveRequest runs strict move payload validation when strict mode
// and a configured account are active.
func (s *Server) validateMoveRequest(req *api.MoveLinkRequest) error {

	if !s.strict || !s.hasConfiguredAccount() {
		return nil
	}

	return validateMovePayload(req)
}

// validateMovePayload checks strict-mode name, hash, and passphrase
// formatting for MoveLink requests.
func validateMovePayload(req *api.MoveLinkRequest) error {

	if err := validateArmoredPGPMessage("Name", req.Name); err != nil {
		return err
	}

	if err := validateNameHash(req.Hash); err != nil {
		return err
	}

	if err := validateArmoredPGPMessage("NodePassphrase", req.NodePassphrase); err != nil {
		return err
	}

	if req.NodePassphraseSignature != "" {
		if err := validateArmoredSignature(req.NodePassphraseSignature); err != nil {
			return err
		}
	}

	return nil
}

// moveRequirementsViolation returns the Code 2000 message for a move that
// Proton would refuse, or "" when req is acceptable for node: the original
// hash must match when given, and the node passphrase signature fields must
// be present exactly when node has no key author yet.
func moveRequirementsViolation(node *nodeRecord, req *api.MoveLinkRequest) string {

	if req.OriginalHash != "" && node.link.NameHash != req.OriginalHash {
		return "original hash mismatch"
	}

	resigned := req.NodePassphraseSignature != "" || req.SignatureEmail != ""
	if resigned != (node.link.SignatureEmail == "") {
		return errMsgOutdatedApp
	}

	return ""
}

// applyMoveFields updates node's link fields from req.
func applyMoveFields(node *nodeRecord, req *api.MoveLinkRequest) {

	node.link.ParentLinkID = req.ParentLinkID
	node.link.Name = req.Name
	node.link.NameHash = req.Hash
	node.link.NodePassphrase = req.NodePassphrase
	node.link.NameSignatureEmail = req.NameSignatureEmail

	if req.NodePassphraseSignature != "" {
		node.link.NodePassphraseSignature = req.NodePassphraseSignature
	}

	if req.SignatureEmail != "" {
		node.link.SignatureEmail = req.SignatureEmail
	}

	node.link.ModifyTime = time.Now().Unix()
}

// okLinkResponse returns a successful per-link multi-response entry.
func okLinkResponse(id string) api.LinkResponseItem {

	return api.LinkResponseItem{
		LinkID:   id,
		Response: api.LinkResponseStatus{Code: api.CodeOK},
	}
}

// missingLinkResponse returns a 2501 per-link multi-response entry.
func missingLinkResponse(id string) api.LinkResponseItem {

	return api.LinkResponseItem{
		LinkID: id,
		Response: api.LinkResponseStatus{
			Code:  api.CodeNotExists,
			Error: errMsgLinkNotFound,
		},
	}
}
