package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// MyFiles fetches the user's primary Drive volume, root share, and root
// folder metadata via GET /drive/v2/shares/my-files.
func (c *Client) MyFiles(ctx context.Context) (MyFilesResponse, error) {

	var resp MyFilesResponse
	err := c.DoJSON(ctx, http.MethodGet, "drive/v2/shares/my-files", nil, &resp)

	return resp, err
}

// Volume fetches volume details and quota via GET /drive/volumes/{volumeID}.
func (c *Client) Volume(ctx context.Context, volumeID string) (VolumeResponse, error) {

	var resp VolumeResponse
	path := "drive/volumes/" + url.PathEscape(volumeID)
	err := c.DoJSON(ctx, http.MethodGet, path, nil, &resp)

	return resp, err
}

// LoadLinks loads encrypted metadata for linkIDs via
// POST /drive/v2/volumes/{volumeID}/links.
func (c *Client) LoadLinks(ctx context.Context, volumeID string, linkIDs []string) (LoadLinksResponse, error) {

	var resp LoadLinksResponse
	path := fmt.Sprintf("drive/v2/volumes/%s/links", url.PathEscape(volumeID))
	err := c.DoJSON(ctx, http.MethodPost, path, LinkIDsRequest{LinkIDs: linkIDs}, &resp)

	return resp, err
}

// ListChildren returns one page of child link IDs under folderID via
// GET /drive/v2/volumes/{volumeID}/folders/{linkID}/children.
func (c *Client) ListChildren(
	ctx context.Context,
	volumeID string,
	folderID string,
	params ListChildrenParams,
) (ListChildrenResponse, error) {

	query := url.Values{}
	if params.FoldersOnly {
		query.Set("FoldersOnly", "1")
	}

	if params.AnchorID != "" {
		query.Set("AnchorID", params.AnchorID)
	}

	path := fmt.Sprintf(
		"drive/v2/volumes/%s/folders/%s/children",
		url.PathEscape(volumeID),
		url.PathEscape(folderID),
	)
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}

	var resp ListChildrenResponse
	err := c.DoJSON(ctx, http.MethodGet, path, nil, &resp)

	return resp, err
}

// CreateFolder creates a new folder via
// POST /drive/v2/volumes/{volumeID}/folders.
func (c *Client) CreateFolder(
	ctx context.Context,
	volumeID string,
	req *CreateFolderRequest,
) (CreateFolderResponse, error) {

	var resp CreateFolderResponse
	path := fmt.Sprintf("drive/v2/volumes/%s/folders", url.PathEscape(volumeID))
	err := c.DoJSON(ctx, http.MethodPost, path, req, &resp)

	return resp, err
}

// CheckAvailableHashes checks which name hashes are free under parentID via
// POST /drive/v2/volumes/{volumeID}/links/{linkID}/checkAvailableHashes.
func (c *Client) CheckAvailableHashes(
	ctx context.Context,
	volumeID string,
	parentID string,
	req CheckHashesRequest,
) (AvailableHashesResponse, error) {

	var resp AvailableHashesResponse
	path := fmt.Sprintf(
		"drive/v2/volumes/%s/links/%s/checkAvailableHashes",
		url.PathEscape(volumeID),
		url.PathEscape(parentID),
	)
	err := c.DoJSON(ctx, http.MethodPost, path, req, &resp)

	return resp, err
}

// CreateFile creates a draft file link and initial draft revision via
// POST /drive/v2/volumes/{volumeID}/files.
func (c *Client) CreateFile(
	ctx context.Context,
	volumeID string,
	req *CreateFileRequest,
) (CreateFileResponse, error) {

	var resp CreateFileResponse
	path := fmt.Sprintf("drive/v2/volumes/%s/files", url.PathEscape(volumeID))
	err := c.DoJSON(ctx, http.MethodPost, path, req, &resp)

	return resp, err
}

// CreateRevision creates a new draft revision on an existing file via
// POST /drive/v2/volumes/{volumeID}/files/{linkID}/revisions.
func (c *Client) CreateRevision(
	ctx context.Context,
	volumeID string,
	linkID string,
	req CreateRevisionRequest,
) (CreateRevisionResponse, error) {

	var resp CreateRevisionResponse
	path := fmt.Sprintf(
		"drive/v2/volumes/%s/files/%s/revisions",
		url.PathEscape(volumeID),
		url.PathEscape(linkID),
	)
	err := c.DoJSON(ctx, http.MethodPost, path, req, &resp)

	return resp, err
}

// VerificationData fetches the block verifier challenge and content key
// packet for a draft revision via the v2 revision verification route.
func (c *Client) VerificationData(
	ctx context.Context,
	volumeID string,
	linkID string,
	revisionID string,
) (VerificationResponse, error) {

	var resp VerificationResponse
	path := fmt.Sprintf(
		"drive/v2/volumes/%s/links/%s/revisions/%s/verification",
		url.PathEscape(volumeID),
		url.PathEscape(linkID),
		url.PathEscape(revisionID),
	)
	err := c.DoJSON(ctx, http.MethodGet, path, nil, &resp)

	return resp, err
}

// RequestBlockUpload requests storage upload URLs and tokens for a batch of
// blocks via POST /drive/blocks.
func (c *Client) RequestBlockUpload(
	ctx context.Context,
	req *RequestUploadRequest,
) (RequestUploadResponse, error) {

	var resp RequestUploadResponse
	err := c.DoJSON(ctx, http.MethodPost, "drive/blocks", req, &resp)

	return resp, err
}

// CommitRevision seals a draft revision via
// PUT /drive/v2/volumes/{volumeID}/files/{linkID}/revisions/{revisionID}.
func (c *Client) CommitRevision(
	ctx context.Context,
	volumeID string,
	linkID string,
	revisionID string,
	req CommitRevisionRequest,
) error {

	path := fmt.Sprintf(
		"drive/v2/volumes/%s/files/%s/revisions/%s",
		url.PathEscape(volumeID),
		url.PathEscape(linkID),
		url.PathEscape(revisionID),
	)

	return c.DoJSON(ctx, http.MethodPut, path, req, nil)
}

// GetRevision fetches revision metadata and a page of block download links
// via GET /drive/v2/volumes/{volumeID}/files/{linkID}/revisions/{revisionID}.
func (c *Client) GetRevision(
	ctx context.Context,
	volumeID string,
	linkID string,
	revisionID string,
	params GetRevisionParams,
) (GetRevisionResponse, error) {

	query := url.Values{}
	if params.NoBlockURLs {
		query.Set("NoBlockUrls", "true")
	}

	if params.PageSize > 0 {
		query.Set("PageSize", strconv.Itoa(params.PageSize))
	}

	if params.FromBlockIndex > 0 {
		query.Set("FromBlockIndex", strconv.Itoa(params.FromBlockIndex))
	}

	path := fmt.Sprintf(
		"drive/v2/volumes/%s/files/%s/revisions/%s",
		url.PathEscape(volumeID),
		url.PathEscape(linkID),
		url.PathEscape(revisionID),
	)
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}

	var resp GetRevisionResponse
	err := c.DoJSON(ctx, http.MethodGet, path, nil, &resp)

	return resp, err
}

// DeleteRevision removes a draft or obsolete revision via
// DELETE /drive/v2/volumes/{volumeID}/files/{linkID}/revisions/{revisionID}.
func (c *Client) DeleteRevision(
	ctx context.Context,
	volumeID string,
	linkID string,
	revisionID string,
) error {

	path := fmt.Sprintf(
		"drive/v2/volumes/%s/files/%s/revisions/%s",
		url.PathEscape(volumeID),
		url.PathEscape(linkID),
		url.PathEscape(revisionID),
	)

	return c.DoJSON(ctx, http.MethodDelete, path, nil, nil)
}

// DeleteLinks permanently deletes linkIDs (used to clean up orphan drafts)
// via POST /drive/v2/volumes/{volumeID}/delete_multiple.
func (c *Client) DeleteLinks(
	ctx context.Context,
	volumeID string,
	linkIDs []string,
) (MultiLinkResponse, error) {

	var resp MultiLinkResponse
	path := fmt.Sprintf("drive/v2/volumes/%s/delete_multiple", url.PathEscape(volumeID))
	err := c.DoJSON(ctx, http.MethodPost, path, LinkIDsRequest{LinkIDs: linkIDs}, &resp)

	return resp, err
}

// TrashLinks moves linkIDs to Drive trash via
// POST /drive/v2/volumes/{volumeID}/trash_multiple.
func (c *Client) TrashLinks(
	ctx context.Context,
	volumeID string,
	linkIDs []string,
) (MultiLinkResponse, error) {

	var resp MultiLinkResponse
	path := fmt.Sprintf("drive/v2/volumes/%s/trash_multiple", url.PathEscape(volumeID))
	err := c.DoJSON(ctx, http.MethodPost, path, LinkIDsRequest{LinkIDs: linkIDs}, &resp)

	return resp, err
}

// RenameLink renames a link in place via
// PUT /drive/v2/volumes/{volumeID}/links/{linkID}/rename.
func (c *Client) RenameLink(
	ctx context.Context,
	volumeID string,
	linkID string,
	req RenameLinkRequest,
) error {

	path := fmt.Sprintf(
		"drive/v2/volumes/%s/links/%s/rename",
		url.PathEscape(volumeID),
		url.PathEscape(linkID),
	)

	return c.DoJSON(ctx, http.MethodPut, path, req, nil)
}

// MoveLink moves and optionally renames a link via
// PUT /drive/v2/volumes/{volumeID}/links/{linkID}/move.
func (c *Client) MoveLink(
	ctx context.Context,
	volumeID string,
	linkID string,
	req *MoveLinkRequest,
) error {

	path := fmt.Sprintf(
		"drive/v2/volumes/%s/links/%s/move",
		url.PathEscape(volumeID),
		url.PathEscape(linkID),
	)

	return c.DoJSON(ctx, http.MethodPut, path, req, nil)
}

// LatestEventID fetches the current volume event cursor via
// GET /drive/volumes/{volumeID}/events/latest.
func (c *Client) LatestEventID(ctx context.Context, volumeID string) (LatestEventResponse, error) {

	var resp LatestEventResponse
	path := fmt.Sprintf("drive/volumes/%s/events/latest", url.PathEscape(volumeID))
	err := c.DoJSON(ctx, http.MethodGet, path, nil, &resp)

	return resp, err
}

// Events fetches volume events since eventID via
// GET /drive/v2/volumes/{volumeID}/events/{eventID}.
func (c *Client) Events(
	ctx context.Context,
	volumeID string,
	eventID string,
) (EventsResponse, error) {

	var resp EventsResponse
	path := fmt.Sprintf(
		"drive/v2/volumes/%s/events/%s",
		url.PathEscape(volumeID),
		url.PathEscape(eventID),
	)
	err := c.DoJSON(ctx, http.MethodGet, path, nil, &resp)

	return resp, err
}
