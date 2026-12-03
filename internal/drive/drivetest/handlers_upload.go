package drivetest

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// maxMultipartMemory caps multipart parsing buffer size for block uploads.
const maxMultipartMemory = 8 << 20

// handleCreateFile serves POST /drive/v2/volumes/{volumeID}/files.
func (s *Server) handleCreateFile(w http.ResponseWriter, r *http.Request) {

	var req api.CreateFileRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	if s.strict {
		if err := validateContentKeyPacket(req.ContentKeyPacket); err != nil {
			writeError(w, http.StatusUnprocessableEntity, api.CodeInvalidValue, err.Error(), nil)
			return
		}
	}

	code, err := randomVerificationCode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, api.CodeInvalidValue, err.Error(), nil)
		return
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

	fileInfo := s.insertDraftFileLocked(&req, code)

	writeOK(w, api.CodeOK, api.CreateFileResponse{File: fileInfo})
}

// insertDraftFileLocked creates a draft file link and its initial draft
// revision while s.mu is held.
func (s *Server) insertDraftFileLocked(
	req *api.CreateFileRequest,
	code [verifierTokenLen]byte,
) api.FileIDInfo {

	nowSec := time.Now().Unix()
	linkID := s.nextIDLocked("file")
	revID := s.nextIDLocked("rev")

	rev := &revisionRecord{
		id:               revID,
		state:            api.RevisionStateDraft,
		createTime:       nowSec,
		verificationCode: code,
		blocks:           make(map[int]*blockRecord),
	}

	s.nodes[linkID] = &nodeRecord{
		link: api.LinkInfo{
			LinkID:                  linkID,
			Type:                    api.LinkTypeFile,
			ParentLinkID:            req.ParentLinkID,
			State:                   api.LinkStateDraft,
			CreateTime:              nowSec,
			ModifyTime:              nowSec,
			Name:                    req.Name,
			NameHash:                req.Hash,
			NodeKey:                 req.NodeKey,
			NodePassphrase:          req.NodePassphrase,
			NodePassphraseSignature: req.NodePassphraseSignature,
			SignatureEmail:          req.SignatureAddress,
			NameSignatureEmail:      req.SignatureAddress,
		},
		contentKeyPacket:    req.ContentKeyPacket,
		contentKeyPacketSig: req.ContentKeyPacketSignature,
		mediaType:           req.MIMEType,
		draftRevID:          revID,
		draftClientUID:      req.ClientUID,
		revisions:           map[string]*revisionRecord{revID: rev},
	}

	return api.FileIDInfo{
		ID:         linkID,
		RevisionID: revID,
		ClientUID:  req.ClientUID,
	}
}

// handleCreateRevision serves the v2 create-revision endpoint.
func (s *Server) handleCreateRevision(w http.ResponseWriter, r *http.Request, linkID string) {

	var req api.CreateRevisionRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	code, err := randomVerificationCode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, api.CodeInvalidValue, err.Error(), nil)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	node, ok := s.nodes[linkID]
	if !ok || node.link.State == api.LinkStateDeleted || node.link.Type != api.LinkTypeFile {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "file does not exist", nil)
		return
	}

	if node.draftRevID != "" {
		writeConflict(w, http.StatusConflict, node)
		return
	}

	if req.CurrentRevisionID != "" && req.CurrentRevisionID != node.activeRevID {
		writeError(w, http.StatusConflict, api.CodeInvalidRequirements, "current revision mismatch", nil)
		return
	}

	revID := s.nextIDLocked("rev")
	node.revisions[revID] = &revisionRecord{
		id:               revID,
		state:            api.RevisionStateDraft,
		createTime:       time.Now().Unix(),
		verificationCode: code,
		blocks:           make(map[int]*blockRecord),
	}
	node.draftRevID = revID
	node.draftClientUID = req.ClientUID

	writeOK(w, api.CodeOK, api.CreateRevisionResponse{
		Revision: api.RevisionIDInfo{ID: revID},
	})
}

// handleVerification serves GET .../links/{id}/revisions/{revID}/verification.
func (s *Server) handleVerification(w http.ResponseWriter, linkID, revID string) {

	s.mu.Lock()
	defer s.mu.Unlock()

	node, rev, found := s.lookupRevisionLocked(linkID, revID)
	if !found {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "revision does not exist", nil)
		return
	}

	writeOK(w, api.CodeOK, api.VerificationResponse{
		VerificationCode: base64.StdEncoding.EncodeToString(rev.verificationCode[:]),
		ContentKeyPacket: node.contentKeyPacket,
	})
}

// handleRequestBlocks serves POST /drive/blocks.
func (s *Server) handleRequestBlocks(w http.ResponseWriter, r *http.Request) {

	var req api.RequestUploadRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if req.VolumeID != "" && req.VolumeID != s.volumeID {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "volume does not exist", nil)
		return
	}

	_, rev, found := s.lookupRevisionLocked(req.LinkID, req.RevisionID)
	if !found || rev.state != api.RevisionStateDraft {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "draft revision does not exist", nil)
		return
	}

	links, err := s.registerBlockBatchLocked(&req, rev)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, api.CodeInvalidValue, err.Error(), nil)
		return
	}

	writeOK(w, api.CodeOK, api.RequestUploadResponse{UploadLinks: links})
}

// registerBlockBatchLocked validates and records one POST /drive/blocks
// batch while s.mu is held.
func (s *Server) registerBlockBatchLocked(
	req *api.RequestUploadRequest,
	rev *revisionRecord,
) ([]api.BlockUploadLink, error) {

	links := make([]api.BlockUploadLink, 0, len(req.BlockList))
	for _, blk := range req.BlockList {
		if blk.Index < 1 {
			return nil, fmt.Errorf("%w: block index must be >= 1", errStrictValidation)
		}

		var verifierToken string
		if blk.Verifier != nil {
			verifierToken = blk.Verifier.Token
		}

		if s.strict && verifierToken == "" {
			return nil, fmt.Errorf("%w: missing verifier token", errStrictValidation)
		}

		token := s.nextIDLocked("tok")
		rev.blocks[blk.Index] = &blockRecord{
			index:                 blk.Index,
			token:                 token,
			expectedVerifierToken: verifierToken,
			expectedHash:          blk.Hash,
			encSignature:          blk.EncSignature,
		}
		s.targets[token] = uploadTarget{
			linkID:     req.LinkID,
			revisionID: req.RevisionID,
			blockIndex: blk.Index,
		}
		links = append(links, api.BlockUploadLink{
			Index:   blk.Index,
			BareURL: s.httpServer.URL + "/storage/blocks/" + token,
			Token:   token,
		})
	}

	return links, nil
}

// handleStorageUpload serves POST /storage/blocks/{token}, running strict
// verifier, hash, and SEIPD checks on the uploaded ciphertext.
func (s *Server) handleStorageUpload(w http.ResponseWriter, r *http.Request, token string) {

	ciphertext, ok := readMultipartBlock(w, r)
	if !ok {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ref, err := s.lookupDraftBlockLocked(token)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, err.Error(), nil)
		return
	}

	sum, seipdVersion, err := s.validateUploadedBlockLocked(ref.node, ref.rev, ref.blk, ciphertext)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, api.CodeInvalidValue, err.Error(), nil)
		return
	}

	ref.blk.ciphertext = ciphertext
	ref.blk.digest = sum
	ref.blk.uploaded = true
	if seipdVersion != 0 && ref.rev.seipdVersion == 0 {
		ref.rev.seipdVersion = seipdVersion
	}

	writeOK(w, api.CodeOK, nil)
}

// lookupDraftBlockLocked resolves a storage token to its draft node,
// revision, and block record while s.mu is held.
func (s *Server) lookupDraftBlockLocked(token string) (draftBlockRef, error) {

	target, found := s.targets[token]
	if !found {
		return draftBlockRef{}, fmt.Errorf("%w: upload token not found", errStrictValidation)
	}

	node, rev, revFound := s.lookupRevisionLocked(target.linkID, target.revisionID)
	if !revFound || rev.state != api.RevisionStateDraft {
		return draftBlockRef{}, fmt.Errorf("%w: draft revision not found", errStrictValidation)
	}

	blk := rev.blocks[target.blockIndex]
	if blk == nil {
		return draftBlockRef{}, fmt.Errorf("%w: block not found", errStrictValidation)
	}

	return draftBlockRef{node: node, rev: rev, blk: blk}, nil
}

// handleStorageDownload serves GET /storage/blocks/{token}.
func (s *Server) handleStorageDownload(w http.ResponseWriter, token string) {

	s.mu.Lock()
	data, ok := s.loadBlockBytesLocked(token)
	s.mu.Unlock()

	if !ok {
		writeError(w, http.StatusNotFound, api.CodeNotExists, "block not found", nil)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	//nolint:errcheck,gosec // G104: test server write error cannot be recovered
	w.Write(data)
}

// loadBlockBytesLocked copies uploaded ciphertext for token while s.mu is
// held.
func (s *Server) loadBlockBytesLocked(token string) ([]byte, bool) {

	target, found := s.targets[token]
	if !found {
		return nil, false
	}

	_, rev, revFound := s.lookupRevisionLocked(target.linkID, target.revisionID)
	if !revFound {
		return nil, false
	}

	blk := rev.blocks[target.blockIndex]
	if blk == nil || !blk.uploaded {
		return nil, false
	}

	return slices.Clone(blk.ciphertext), true
}

// handleCommitRevision serves the v2 commit-revision endpoint.
func (s *Server) handleCommitRevision(w http.ResponseWriter, r *http.Request, linkID, revID string) {

	var req api.CommitRevisionRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	s.mu.Lock()
	xattrValidator := s.xattrValidator
	strict := s.strict
	s.mu.Unlock()

	if strict && xattrValidator != nil {
		if err := xattrValidator(linkID, req.XAttr); err != nil {
			writeError(w, http.StatusUnprocessableEntity, api.CodeUnprocessableEntity, err.Error(), nil)
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	node, rev, found := s.lookupRevisionLocked(linkID, revID)
	if !found || rev.state != api.RevisionStateDraft {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "draft revision does not exist", nil)
		return
	}

	totalSize, err := s.validateCommitLocked(node, rev, req)
	if err != nil {
		code := api.CodeInvalidValue
		if len(req.XAttr) > maxXAttrLength {
			code = api.CodeUnprocessableEntity
		}

		writeError(w, http.StatusUnprocessableEntity, code, err.Error(), nil)

		return
	}

	s.activateRevisionLocked(node, rev, req, totalSize)

	writeOK(w, api.CodeOK, nil)
}

// activateRevisionLocked transitions rev from draft to active and records
// the corresponding volume event while s.mu is held.
func (s *Server) activateRevisionLocked(
	node *nodeRecord,
	rev *revisionRecord,
	req api.CommitRevisionRequest,
	totalSize int64,
) {

	if prev := node.revisions[node.activeRevID]; prev != nil {
		prev.state = api.RevisionStateObsolete
	}

	rev.state = api.RevisionStateActive
	rev.manifestSignature = req.ManifestSignature
	rev.signatureEmail = req.SignatureAddress
	rev.xattr = req.XAttr
	rev.checksumVerified = req.ChecksumVerified
	rev.encryptedSize = totalSize

	if node.seipdVersion == 0 && rev.seipdVersion != 0 {
		node.seipdVersion = rev.seipdVersion
	}

	eventType := api.EventTypeUpdate
	if node.link.State == api.LinkStateDraft {
		eventType = api.EventTypeCreate
	}

	node.link.State = api.LinkStateActive
	node.link.ModifyTime = time.Now().Unix()
	node.activeRevID = rev.id
	node.draftRevID = ""
	node.draftClientUID = ""
	s.usedSpace += totalSize
	s.appendEventLocked(eventType, node)
}

// handleGetRevision serves the v2 get-revision endpoint.
func (s *Server) handleGetRevision(w http.ResponseWriter, r *http.Request, linkID, revID string) {

	params := parseRevisionQuery(r, s.pageSize)

	s.mu.Lock()
	defer s.mu.Unlock()

	_, rev, found := s.lookupRevisionLocked(linkID, revID)
	if !found {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "revision does not exist", nil)
		return
	}

	blocks := s.collectRevisionBlocksLocked(rev, params)

	writeOK(w, api.CodeOK, api.GetRevisionResponse{
		Revision: api.RevisionDetails{
			ID:                rev.id,
			State:             rev.state,
			Size:              rev.encryptedSize,
			CreateTime:        rev.createTime,
			ManifestSignature: rev.manifestSignature,
			XAttr:             rev.xattr,
			SignatureEmail:    rev.signatureEmail,
			ChecksumVerified:  rev.checksumVerified,
			Blocks:            blocks,
		},
	})
}

// parseRevisionQuery extracts GetRevision query parameters with defaults.
func parseRevisionQuery(r *http.Request, defaultPage int) api.GetRevisionParams {

	params := api.GetRevisionParams{
		FromBlockIndex: 1,
		PageSize:       defaultPage,
		NoBlockURLs:    r.URL.Query().Get("NoBlockUrls") == "true",
	}

	if raw := r.URL.Query().Get("FromBlockIndex"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			params.FromBlockIndex = parsed
		}
	}

	if raw := r.URL.Query().Get("PageSize"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			params.PageSize = parsed
		}
	}

	return params
}

// collectRevisionBlocksLocked builds one paginated slice of [api.BlockInfo]
// from rev while s.mu is held.
func (s *Server) collectRevisionBlocksLocked(
	rev *revisionRecord,
	params api.GetRevisionParams,
) []api.BlockInfo {

	indices := sortedBlockIndices(rev.blocks)
	blocks := make([]api.BlockInfo, 0, len(indices))

	for _, idx := range indices {
		if idx < params.FromBlockIndex {
			continue
		}

		blk := rev.blocks[idx]
		if !blk.uploaded {
			continue
		}

		info := api.BlockInfo{
			Index:        blk.index,
			Hash:         base64.StdEncoding.EncodeToString(blk.digest[:]),
			EncSignature: blk.encSignature,
		}
		if !params.NoBlockURLs {
			info.BareURL = s.httpServer.URL + "/storage/blocks/" + blk.token
			info.Token = blk.token
		}

		blocks = append(blocks, info)
		if len(blocks) >= params.PageSize {
			break
		}
	}

	return blocks
}

// handleDeleteRevision serves the v2 delete-revision endpoint.
func (s *Server) handleDeleteRevision(w http.ResponseWriter, linkID, revID string) {

	s.mu.Lock()
	defer s.mu.Unlock()

	node, _, found := s.lookupRevisionLocked(linkID, revID)
	if !found {
		writeError(w, http.StatusUnprocessableEntity, api.CodeNotExists, "revision does not exist", nil)
		return
	}

	delete(node.revisions, revID)
	if node.draftRevID == revID {
		node.draftRevID = ""
		node.draftClientUID = ""
	}

	writeOK(w, api.CodeOK, nil)
}

// validateUploadedBlockLocked checks strict-mode invariants when a block
// payload arrives at storage.
func (s *Server) validateUploadedBlockLocked(
	node *nodeRecord,
	rev *revisionRecord,
	blk *blockRecord,
	ciphertext []byte,
) ([sha256.Size]byte, uint8, error) {

	if !s.strict {
		return sha256.Sum256(ciphertext), 0, nil
	}

	if err := validateVerifierToken(rev.verificationCode, ciphertext, blk.expectedVerifierToken); err != nil {
		return [sha256.Size]byte{}, 0, err
	}

	sum, err := validateBlockHash(ciphertext, blk.expectedHash)
	if err != nil {
		return [sha256.Size]byte{}, 0, err
	}

	seipdVersion, err := inspectBlockSEIPDVersion(ciphertext)
	if err != nil {
		return [sha256.Size]byte{}, 0, err
	}

	if err := checkSEIPDConsistency(node.seipdVersion, rev.seipdVersion, blk.index, seipdVersion); err != nil {
		return [sha256.Size]byte{}, 0, err
	}

	return sum, seipdVersion, nil
}

// checkSEIPDConsistency enforces that every block in a revision and every
// revision of a file uses the same OpenPGP SEIPD packet version.
func checkSEIPDConsistency(fileVer, revVer uint8, blockIdx int, gotVer uint8) error {

	if revVer != 0 && gotVer != revVer {
		return fmt.Errorf(
			"%w: block %d SEIPD v%d does not match revision SEIPD v%d",
			errStrictValidation,
			blockIdx,
			gotVer,
			revVer,
		)
	}

	if fileVer != 0 && gotVer != fileVer {
		return fmt.Errorf(
			"%w: revision SEIPD v%d does not match file SEIPD v%d",
			errStrictValidation,
			gotVer,
			fileVer,
		)
	}

	return nil
}

// validateCommitLocked verifies strict commit invariants and returns the
// total encrypted byte size of rev's uploaded blocks.
func (s *Server) validateCommitLocked(
	node *nodeRecord,
	rev *revisionRecord,
	req api.CommitRevisionRequest,
) (int64, error) {

	digests, totalSize, err := s.collectCommitDigestsLocked(rev)
	if err != nil {
		return 0, err
	}

	if !s.strict {
		return totalSize, nil
	}

	if err := validateXAttr(req.XAttr); err != nil {
		return 0, err
	}

	if node.seipdVersion != 0 && rev.seipdVersion != 0 && rev.seipdVersion != node.seipdVersion {
		return 0, fmt.Errorf(
			"%w: revision SEIPD v%d does not match file SEIPD v%d",
			errStrictValidation,
			rev.seipdVersion,
			node.seipdVersion,
		)
	}

	if err := validateManifestSignature(s.verifierKeyring, digests, req.ManifestSignature); err != nil {
		return 0, err
	}

	return totalSize, nil
}

// collectCommitDigestsLocked checks that every requested block was uploaded
// in consecutive 1..N order and returns their SHA-256 digests and total
// encrypted size.
func (s *Server) collectCommitDigestsLocked(rev *revisionRecord) ([][sha256.Size]byte, int64, error) {

	indices := sortedBlockIndices(rev.blocks)
	digests := make([][sha256.Size]byte, 0, len(indices))
	var totalSize int64

	for expectedIdx, idx := range indices {
		blk := rev.blocks[idx]
		if !blk.uploaded {
			return nil, 0, fmt.Errorf("%w: block %d was requested but not uploaded", errStrictValidation, idx)
		}

		if s.strict && idx != expectedIdx+1 {
			return nil, 0, fmt.Errorf("%w: non-consecutive block index %d", errStrictValidation, idx)
		}

		digests = append(digests, blk.digest)
		totalSize += int64(len(blk.ciphertext))
	}

	return digests, totalSize, nil
}

// lookupRevisionLocked finds a non-deleted file link and revision while
// s.mu is held.
func (s *Server) lookupRevisionLocked(linkID, revID string) (*nodeRecord, *revisionRecord, bool) {

	node, ok := s.nodes[linkID]
	if !ok || node.link.State == api.LinkStateDeleted {
		return nil, nil, false
	}

	rev, ok := node.revisions[revID]
	if !ok {
		return nil, nil, false
	}

	return node, rev, true
}

// readMultipartBlock parses the "Block" file part from a multipart/form-data
// storage POST request without buffering unbounded form data.
func readMultipartBlock(w http.ResponseWriter, r *http.Request) ([]byte, bool) {

	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, api.CodeInvalidValue, "invalid multipart block upload", nil)
		return nil, false
	}

	for {
		part, nextErr := mr.NextPart()
		if nextErr != nil {
			writeError(w, http.StatusBadRequest, api.CodeInvalidValue, "missing Block multipart field", nil)
			return nil, false
		}

		if part.FormName() != "Block" {
			if closeErr := part.Close(); closeErr != nil {
				writeError(w, http.StatusBadRequest, api.CodeInvalidValue, "close skipped part failed", nil)
				return nil, false
			}

			continue
		}

		data, readErr := io.ReadAll(io.LimitReader(part, maxMultipartMemory))
		closeErr := part.Close()
		if readErr != nil || closeErr != nil {
			writeError(w, http.StatusBadRequest, api.CodeInvalidValue, "read Block part failed", nil)
			return nil, false
		}

		return data, true
	}
}

// sortedBlockIndices returns the block map's keys in ascending order.
func sortedBlockIndices(blocks map[int]*blockRecord) []int {

	indices := make([]int, 0, len(blocks))
	for idx := range blocks {
		indices = append(indices, idx)
	}

	slices.Sort(indices)

	return indices
}
