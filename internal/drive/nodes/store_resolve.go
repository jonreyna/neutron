package nodes

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
)

// myFilesSegment is the optional leading Drive root prefix stripped from
// paths passed to [Store.Resolve].
const myFilesSegment = "my-files"

// Resolve walks Drive path p starting at the My Files root folder.
//
// Each path segment is resolved first from the bounded cache, then by
// matching wire HMAC-SHA256 NameHash across folder children, and finally by
// decrypting sibling names as a fallback for Proton Drive 3.x hash
// mismatches (rclone#9622). Signatures are verified best-effort. When mode
// is [ResolveCreate], missing segments are created as folders with
// singleflight deduplication and 2500 conflict recovery.
func (s *Store) Resolve(ctx context.Context, p string, mode ResolveMode) (Node, error) {

	segments, err := parsePath(p)
	if err != nil {
		return Node{}, err
	}

	current, err := s.Root(ctx)
	if err != nil {
		return Node{}, err
	}

	for i, seg := range segments {
		if !current.IsFolder() {
			return Node{}, fmt.Errorf("resolve %q under %s: %w", seg, current.ID, ErrNotFolder)
		}

		isLast := i == len(segments)-1
		next, stepErr := s.resolveSegment(ctx, current.ID, seg, mode)
		if stepErr != nil {
			return Node{}, stepErr
		}

		if (!isLast || mode == ResolveCreate) && !next.IsFolder() {
			return Node{}, fmt.Errorf("path segment %q: %w", seg, ErrNotFolder)
		}

		current = next
	}

	return current, nil
}

// resolveSegment resolves or creates one child named seg under parentID,
// collapsing concurrent identical lookups through resolveFlight.
func (s *Store) resolveSegment(
	ctx context.Context,
	parentID string,
	seg string,
	mode ResolveMode,
) (Node, error) {

	if cached, ok := s.cache.lookupChild(parentID, seg, ""); ok {
		return cached.Node, nil
	}

	key := fmt.Sprintf("%s%s%d%s%s", parentID, keySeparator, mode, keySeparator, seg)
	node, err := s.resolveFlight.DoContext(ctx, key, func() (Node, error) {
		if cached, ok := s.cache.lookupChild(parentID, seg, ""); ok {
			return cached.Node, nil
		}

		flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightTimeout)
		defer cancel()

		return s.resolveSegmentOnce(flightCtx, parentID, seg, mode)
	})
	if err != nil {
		return Node{}, fmt.Errorf("resolve %q: %w", seg, err)
	}

	return node, nil
}

// resolveSegmentOnce executes a single cache lookup, hash-then-name folder
// scan, and optional folder creation for seg under parentID.
func (s *Store) resolveSegmentOnce(
	ctx context.Context,
	parentID string,
	seg string,
	mode ResolveMode,
) (Node, error) {

	boot, parentEntry, err := s.prepareFolderListing(ctx, parentID)
	if err != nil {
		return Node{}, err
	}

	if len(parentEntry.Keys.HashKey) == 0 {
		return Node{}, fmt.Errorf("parent %s: %w", parentID, ErrMissingHashKey)
	}

	wantHash, err := s.crypto.HashName(seg, parentEntry.Keys.HashKey)
	if err != nil {
		return Node{}, fmt.Errorf("hash segment %q: %w", seg, err)
	}

	if cached, ok := s.cache.lookupChild(parentID, seg, wantHash); ok {
		return cached.Node, nil
	}

	found, ok, err := s.findChildInFolder(ctx, boot.volumeID, parentEntry, seg, wantHash)
	if err != nil {
		return Node{}, err
	}

	if ok {
		return found, nil
	}

	if mode == ResolveExisting {
		return Node{}, fmt.Errorf("resolve %q under %s: %w", seg, parentID, api.ErrNotFound)
	}

	return s.createOrResolveConflict(ctx, parentID, seg)
}

// findChildInFolder scans parentEntry's active children by wire NameHash
// first, falling back to decrypting sibling names when no hash matches.
func (s *Store) findChildInFolder(
	ctx context.Context,
	volumeID string,
	parentEntry *Entry,
	seg string,
	wantHash string,
) (Node, bool, error) {

	var fallback []api.LinkDetails
	anchor := ""

	for {
		page, err := s.api.ListChildren(ctx, volumeID, parentEntry.Node.ID, api.ListChildrenParams{
			AnchorID: anchor,
		})
		if err != nil {
			return Node{}, false, fmt.Errorf("list children of %s: %w", parentEntry.Node.ID, err)
		}

		scan, pageErr := s.scanPageByHash(ctx, volumeID, parentEntry, page.LinkIDs, seg, wantHash)
		if pageErr != nil {
			return Node{}, false, pageErr
		}

		if scan.found {
			return scan.node, true, nil
		}

		fallback = append(fallback, scan.fallback...)
		if !page.More || page.AnchorID == "" {
			break
		}

		anchor = page.AnchorID
	}

	return s.findChildByDecryptedName(parentEntry, fallback, seg)
}

// scanPageByHash checks cached IDs and raw LoadLinks batches for a wire
// NameHash match before decrypting non-matching siblings.
func (s *Store) scanPageByHash(
	ctx context.Context,
	volumeID string,
	parentEntry *Entry,
	linkIDs []string,
	seg string,
	wantHash string,
) (hashScanResult, error) {

	var uncached []string
	for _, id := range linkIDs {
		if entry, ok := s.cache.get(id); ok {
			if entry.Node.State == api.LinkStateActive &&
				(entry.Node.NameHash == wantHash || entry.Node.Name == seg) {
				return hashScanResult{node: entry.Node, found: true}, nil
			}

			continue
		}

		uncached = append(uncached, id)
	}

	if len(uncached) == 0 {
		return hashScanResult{}, nil
	}

	details, err := s.loadLinkDetailsBatched(ctx, volumeID, uncached)
	if err != nil {
		return hashScanResult{}, err
	}

	return s.matchHashInDetails(parentEntry, details, seg, wantHash)
}

// loadLinkDetailsBatched fetches raw [api.LinkDetails] for linkIDs in batches
// capped at loadLinksBatchSize.
func (s *Store) loadLinkDetailsBatched(
	ctx context.Context,
	volumeID string,
	linkIDs []string,
) ([]api.LinkDetails, error) {

	all := make([]api.LinkDetails, 0, len(linkIDs))
	for start := 0; start < len(linkIDs); start += loadLinksBatchSize {
		end := min(start+loadLinksBatchSize, len(linkIDs))
		resp, err := s.api.LoadLinks(ctx, volumeID, linkIDs[start:end])
		if err != nil {
			return nil, fmt.Errorf("load links for resolve: %w", err)
		}

		all = append(all, resp.Links...)
	}

	return all, nil
}

// matchHashInDetails inspects active links for a wire NameHash match and
// collects non-matching active links for decrypted-name fallback.
func (s *Store) matchHashInDetails(
	parentEntry *Entry,
	details []api.LinkDetails,
	seg string,
	wantHash string,
) (hashScanResult, error) {

	fallback := make([]api.LinkDetails, 0, len(details))
	for i := range details {
		detail := &details[i]
		if detail.Link.State != api.LinkStateActive {
			continue
		}

		if detail.Link.NameHash != wantHash {
			fallback = append(fallback, *detail)
			continue
		}

		entry, err := s.decryptDetailsWithParent(detail, parentEntry.Keys.Key)
		if err != nil {
			return hashScanResult{}, err
		}

		s.cache.put(entry)
		if entry.Node.Name == seg {
			return hashScanResult{node: entry.Node, found: true}, nil
		}
	}

	return hashScanResult{fallback: fallback}, nil
}

// findChildByDecryptedName decrypts each candidate link's name to locate a
// child whose wire NameHash does not match the current HMAC (rclone#9622).
func (s *Store) findChildByDecryptedName(
	parentEntry *Entry,
	candidates []api.LinkDetails,
	seg string,
) (Node, bool, error) {

	parentKR := &pgp.Keyring{Keys: []*pgp.Key{parentEntry.Keys.Key}}
	for i := range candidates {
		detail := &candidates[i]
		decName, err := s.crypto.DecryptName(&cryptomodel.DecryptNameInput{
			ArmoredName: detail.Link.Name,
			ParentKeys:  parentKR,
			VerifyKeys:  s.verifyKeysFor(detail.Link.NameSignatureEmail, parentEntry.Keys.Key),
		})
		if err != nil || decName.Name != seg {
			continue
		}

		entry, decErr := s.decryptDetailsWithParent(detail, parentEntry.Keys.Key)
		if decErr != nil {
			return Node{}, false, decErr
		}

		s.cache.put(entry)

		return entry.Node, true, nil
	}

	return Node{}, false, nil
}

// createOrResolveConflict creates folder seg under parentID, loading the
// existing node if a concurrent creator wins with Proton Code 2500.
func (s *Store) createOrResolveConflict(ctx context.Context, parentID, seg string) (Node, error) {

	node, err := s.CreateFolder(ctx, parentID, seg, time.Time{})
	if err == nil {
		return node, nil
	}

	conflict, ok := errors.AsType[*api.ConflictError](err)
	if !ok || conflict.ExistingID == "" {
		return Node{}, err
	}

	existing, getErr := s.Get(ctx, conflict.ExistingID)
	if getErr != nil {
		return Node{}, fmt.Errorf("load conflicting node %s: %w", conflict.ExistingID, getErr)
	}

	if !existing.IsFolder() {
		return Node{}, fmt.Errorf("path segment %q: %w", seg, ErrNotFolder)
	}

	return existing, nil
}

// parsePath splits a Drive path into validated path segments, stripping an
// optional leading "/my-files" root prefix.
func parsePath(p string) ([]string, error) {

	trimmed := strings.Trim(p, "/")
	if trimmed == "" || trimmed == myFilesSegment {
		return nil, nil
	}

	raw := strings.Split(trimmed, "/")
	if raw[0] == myFilesSegment {
		raw = raw[1:]
	}

	for _, seg := range raw {
		if seg == "" || seg == "." || seg == ".." {
			return nil, fmt.Errorf("%w: invalid segment %q in %q", ErrInvalidPath, seg, p)
		}
	}

	return raw, nil
}
