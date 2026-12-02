package nodes

import (
	"context"
	"fmt"
	"iter"
	"maps"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// Children yields every active child [Node] under parentID across all server
// listing pages. Stopping iteration early terminates pagination immediately.
func (s *Store) Children(ctx context.Context, parentID string) iter.Seq2[Node, error] {

	return s.ChildrenWithOptions(ctx, parentID, ChildrenOptions{})
}

// ChildrenWithOptions yields every active child [Node] under parentID
// matching opts across all server listing pages.
func (s *Store) ChildrenWithOptions(
	ctx context.Context,
	parentID string,
	opts ChildrenOptions,
) iter.Seq2[Node, error] {

	return func(yield func(Node, error) bool) {
		s.iterateChildren(ctx, parentID, opts, yield)
	}
}

// iterateChildren pages through ListChildren under parentID until all pages
// are emitted or yield returns false.
func (s *Store) iterateChildren(
	ctx context.Context,
	parentID string,
	opts ChildrenOptions,
	yield func(Node, error) bool,
) {

	boot, parentEntry, err := s.prepareFolderListing(ctx, parentID)
	if err != nil {
		yield(Node{}, err)
		return
	}

	anchor := ""
	for {
		pageResp, listErr := s.api.ListChildren(ctx, boot.volumeID, parentID, api.ListChildrenParams{
			FoldersOnly: opts.FoldersOnly,
			AnchorID:    anchor,
		})
		if listErr != nil {
			yield(Node{}, fmt.Errorf("list children of %s: %w", parentID, listErr))
			return
		}

		if !s.yieldChildrenPage(ctx, boot.volumeID, parentEntry, pageResp.LinkIDs, opts, yield) {
			return
		}

		if !pageResp.More || pageResp.AnchorID == "" {
			return
		}

		anchor = pageResp.AnchorID
	}
}

// prepareFolderListing bootstraps the volume and confirms parentID is an
// unlocked folder.
func (s *Store) prepareFolderListing(ctx context.Context, parentID string) (*bootstrapState, *Entry, error) {

	boot, err := s.ensureBootstrap(ctx)
	if err != nil {
		return nil, nil, err
	}

	parentEntry, err := s.GetEntry(ctx, parentID)
	if err != nil {
		return nil, nil, err
	}

	if !parentEntry.Node.IsFolder() {
		return nil, nil, fmt.Errorf("list children of %s: %w", parentID, ErrNotFolder)
	}

	return boot, parentEntry, nil
}

// yieldChildrenPage loads any uncached links in linkIDs, caches them, and
// yields active matching nodes in page order. It returns false when iteration
// stops.
func (s *Store) yieldChildrenPage(
	ctx context.Context,
	volumeID string,
	parentEntry *Entry,
	linkIDs []string,
	opts ChildrenOptions,
	yield func(Node, error) bool,
) bool {

	resolved, missing := s.splitCachedIDs(linkIDs)
	if len(missing) > 0 {
		fetched, err := s.fetchAndDecryptBatch(ctx, volumeID, parentEntry, missing)
		if err != nil {
			yield(Node{}, err)
			return false
		}

		maps.Copy(resolved, fetched)
	}

	for _, id := range linkIDs {
		entry, ok := resolved[id]
		if !ok || !matchesChildFilter(&entry.Node, opts) {
			continue
		}

		if !yield(entry.Node, nil) {
			return false
		}
	}

	return true
}

// splitCachedIDs partitions linkIDs into cached entries and missing IDs.
func (s *Store) splitCachedIDs(linkIDs []string) (map[string]*Entry, []string) {

	resolved := make(map[string]*Entry, len(linkIDs))
	var missing []string

	for _, id := range linkIDs {
		if entry, ok := s.cache.get(id); ok {
			resolved[id] = entry
			continue
		}

		missing = append(missing, id)
	}

	return resolved, missing
}

// fetchAndDecryptBatch fetches linkIDs via batched LoadLinks requests,
// decrypts each link with parentEntry.Keys.Key, and inserts them into the
// LRU cache.
func (s *Store) fetchAndDecryptBatch(
	ctx context.Context,
	volumeID string,
	parentEntry *Entry,
	linkIDs []string,
) (map[string]*Entry, error) {

	out := make(map[string]*Entry, len(linkIDs))
	for start := 0; start < len(linkIDs); start += loadLinksBatchSize {
		end := min(start+loadLinksBatchSize, len(linkIDs))
		batch := linkIDs[start:end]

		resp, err := s.api.LoadLinks(ctx, volumeID, batch)
		if err != nil {
			return nil, fmt.Errorf("load child links: %w", err)
		}

		for i := range resp.Links {
			entry, decErr := s.decryptDetailsWithParent(&resp.Links[i], parentEntry.Keys.Key)
			if decErr != nil {
				return nil, decErr
			}

			s.cache.put(entry)
			out[entry.Node.ID] = entry
		}
	}

	return out, nil
}

// matchesChildFilter reports whether node should be emitted by Children.
func matchesChildFilter(node *Node, opts ChildrenOptions) bool {

	if node.State != api.LinkStateActive {
		return false
	}

	if opts.FoldersOnly && !node.IsFolder() {
		return false
	}

	return true
}
