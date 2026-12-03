package pipeline

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/events"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
)

// DriveBackend adapts [*nodes.Store], [*upload.Client], [*events.Client],
// and [cryptomodel.Interface] to [BackendInterface], [EventBackendInterface],
// and [TrashBackendInterface].
type DriveBackend struct {
	// nodes resolves paths, creates folders, trashes links, and caches nodes.
	nodes *nodes.Store
	// uploader prepares, streams, and revises Drive files.
	uploader *upload.Client
	// events polls Drive volume change events when configured.
	events *events.Client
	// crypto decrypts remote revision XAttr when checking remote SHA-1.
	crypto cryptomodel.Interface
}

// sha1ByteLen is the byte length of a decoded SHA-1 digest.
const sha1ByteLen = 20

// NewDriveBackend constructs a [*DriveBackend] over nodesStore and uploader.
// If crypto is nil, [cryptomodel.New](nil) is used.
func NewDriveBackend(
	nodesStore *nodes.Store,
	uploader *upload.Client,
	crypto cryptomodel.Interface,
) *DriveBackend {

	if crypto == nil {
		crypto = cryptomodel.New(nil)
	}

	return &DriveBackend{
		nodes:    nodesStore,
		uploader: uploader,
		crypto:   crypto,
	}
}

// ResolveDest resolves dest under My Files, creating missing folders when
// mode is [nodes.ResolveCreate].
func (b *DriveBackend) ResolveDest(ctx context.Context, dest string, mode nodes.ResolveMode) (nodes.Node, error) {

	node, err := b.nodes.Resolve(ctx, dest, mode)
	if err != nil {
		return nodes.Node{}, fmt.Errorf("resolve destination %q: %w", dest, err)
	}

	return node, nil
}

// CreateFolder creates folder name under parentID.
func (b *DriveBackend) CreateFolder(
	ctx context.Context,
	parentID string,
	name string,
	mtime time.Time,
) (nodes.Node, error) {

	node, err := b.nodes.CreateFolder(ctx, parentID, name, mtime)
	if err != nil {
		return nodes.Node{}, fmt.Errorf("create folder %q: %w", name, err)
	}

	return node, nil
}

// GetNode fetches and decrypts link id.
func (b *DriveBackend) GetNode(ctx context.Context, id string) (nodes.Node, error) {

	node, err := b.nodes.Get(ctx, id)
	if err != nil {
		return nodes.Node{}, fmt.Errorf("get node %s: %w", id, err)
	}

	return node, nil
}

// Prepare opens absPath, prepares the encrypted small-file upload ahead of
// the network, and closes the file descriptor before returning.
func (b *DriveBackend) Prepare(
	ctx context.Context,
	parentID string,
	name string,
	absPath string,
	mtime time.Time,
) (*PreparedFile, error) {

	//nolint:gosec // G304: absPath comes from validated local sync source walk
	f, err := os.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", absPath, err)
	}

	prep, prepErr := b.uploader.Prepare(ctx, parentID, name, f, &upload.Options{ModificationTime: mtime})
	closeErr := f.Close()
	if prepErr != nil {
		return nil, fmt.Errorf("prepare %s: %w", absPath, prepErr)
	}

	if closeErr != nil {
		return nil, fmt.Errorf("close %s: %w", absPath, closeErr)
	}

	return &PreparedFile{
		SendFunc:  prep.Send,
		SizeBytes: prep.Size(),
	}, nil
}

// Upload opens absPath and streams it as a new Drive file under parentID.
func (b *DriveBackend) Upload(
	ctx context.Context,
	parentID string,
	name string,
	absPath string,
	mtime time.Time,
) (upload.Result, error) {

	//nolint:gosec // G304: absPath comes from validated local sync source walk
	f, err := os.Open(absPath)
	if err != nil {
		return upload.Result{}, fmt.Errorf("open %s: %w", absPath, err)
	}

	res, upErr := b.uploader.Upload(ctx, parentID, name, f, &upload.Options{ModificationTime: mtime})
	closeErr := f.Close()
	if upErr != nil {
		return upload.Result{}, fmt.Errorf("upload %s: %w", absPath, upErr)
	}

	if closeErr != nil {
		return upload.Result{}, fmt.Errorf("close %s: %w", absPath, closeErr)
	}

	return res, nil
}

// UploadRevision opens absPath and uploads a new revision on existing fileID.
func (b *DriveBackend) UploadRevision(
	ctx context.Context,
	fileID string,
	absPath string,
	mtime time.Time,
) (upload.Result, error) {

	//nolint:gosec // G304: absPath comes from validated local sync source walk
	f, err := os.Open(absPath)
	if err != nil {
		return upload.Result{}, fmt.Errorf("open %s: %w", absPath, err)
	}

	res, upErr := b.uploader.UploadRevision(ctx, fileID, f, &upload.Options{ModificationTime: mtime})
	closeErr := f.Close()
	if upErr != nil {
		return upload.Result{}, fmt.Errorf("upload revision %s: %w", absPath, upErr)
	}

	if closeErr != nil {
		return upload.Result{}, fmt.Errorf("close %s: %w", absPath, closeErr)
	}

	return res, nil
}

// RemoteSHA1 decrypts the active revision XAttr of nodeID and decodes its
// 20-byte SHA-1 digest.
func (b *DriveBackend) RemoteSHA1(ctx context.Context, nodeID string) ([20]byte, bool, error) {

	entry, err := b.nodes.GetEntry(ctx, nodeID)
	if err != nil {
		return [20]byte{}, false, fmt.Errorf("load node %s for sha1: %w", nodeID, err)
	}

	if entry.Node.XAttr == "" {
		return [20]byte{}, false, nil
	}

	dec, err := b.crypto.DecryptXAttr(&cryptomodel.DecryptXAttrInput{
		ArmoredXAttr: entry.Node.XAttr,
		NodeKey:      entry.Keys.Key,
	})
	if err != nil {
		return [20]byte{}, false, fmt.Errorf("decrypt xattr for %s: %w", nodeID, err)
	}

	if dec.XAttr.SHA1 == "" {
		return [20]byte{}, false, nil
	}

	sum, ok := parseHexSHA1(dec.XAttr.SHA1)

	return sum, ok, nil
}

// InvalidateNode removes nodeID from the underlying node cache.
func (b *DriveBackend) InvalidateNode(nodeID string) { b.nodes.Invalidate(nodeID) }

// WithEvents attaches an [*events.Client] to b so rule 0 polls volume events.
func (b *DriveBackend) WithEvents(ev *events.Client) *DriveBackend {

	b.events = ev
	return b
}

// PollEvents polls volume events starting after cursor when an
// [*events.Client] is configured on b.
func (b *DriveBackend) PollEvents(ctx context.Context, cursor events.Cursor) (events.PollResult, error) {

	if b.events == nil {
		return events.PollResult{}, nil
	}

	res, err := b.events.Poll(ctx, cursor)
	if err != nil {
		return res, fmt.Errorf("poll drive events: %w", err)
	}

	return res, nil
}

// TrashNodes moves ids to the Proton Drive volume trash.
func (b *DriveBackend) TrashNodes(ctx context.Context, ids ...string) error {

	if err := b.nodes.Trash(ctx, ids...); err != nil {
		return fmt.Errorf("trash drive nodes: %w", err)
	}

	return nil
}

// MoveNode moves and/or renames nodeID to newName under newParentID.
func (b *DriveBackend) MoveNode(ctx context.Context, nodeID, newParentID, newName string) (nodes.Node, error) {

	node, err := b.nodes.Move(ctx, nodeID, newParentID, newName)
	if err != nil {
		return nodes.Node{}, fmt.Errorf("move drive node %s: %w", nodeID, err)
	}

	return node, nil
}

// parseHexSHA1 decodes a 40-char hex SHA-1 digest into a 20-byte array.
func parseHexSHA1(s string) ([20]byte, bool) {

	var out [20]byte
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != sha1ByteLen {
		return out, false
	}

	copy(out[:], raw)

	return out, true
}
