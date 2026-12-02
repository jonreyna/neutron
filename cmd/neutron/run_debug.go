package main

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

const (
	// defaultGoldenOutDir is the default output root for captured vectors.
	defaultGoldenOutDir = "testdata/vectors/proton-golden"
	// captureDirPerm sets owner-rwx, group-rx permissions on vector folders.
	captureDirPerm = 0o750
	// captureFilePerm sets owner-rw permissions on captured vector.json files.
	captureFilePerm = 0o600
	// myFilesPrefix is stripped from --dest paths before walking from root.
	myFilesPrefix = "my-files"
)

// errUnknownDebugCommand reports an unrecognized subcommand under "debug".
var errUnknownDebugCommand = errors.New("unknown debug command")

// errMissingCaptureFlag reports a missing required flag on "debug capture".
var errMissingCaptureFlag = errors.New("missing capture flag")

// errThrowawayRequired refuses to export keys without explicit throwaway
// confirmation.
var errThrowawayRequired = errors.New("throwaway account confirmation required")

// errDestNotFound reports a missing path segment under --dest.
var errDestNotFound = errors.New("destination path not found")

// errMissingRevision reports a file link without an active revision.
var errMissingRevision = errors.New("missing active revision")

// runDebug dispatches hidden diagnostic subcommands under "neutron debug".
func runDebug(ctx context.Context, args []string, stdout, stderr io.Writer) error {

	if len(args) == 0 {
		return errorUsage(fmt.Errorf("%w: expected capture", errUnknownDebugCommand))
	}

	if args[0] == "capture" {
		return runDebugCapture(ctx, args[1:], stdout, stderr)
	}

	return errorUsage(fmt.Errorf("%w %q", errUnknownDebugCommand, args[0]))
}

// runDebugCapture parses flags and executes "neutron debug capture".
func runDebugCapture(ctx context.Context, args []string, stdout, stderr io.Writer) error {

	opts, err := parseCaptureFlags(args, stderr)
	if err != nil {
		return err
	}

	return executeCapture(ctx, &opts, stdout)
}

// parseCaptureFlags parses and validates the flags for "debug capture".
func parseCaptureFlags(args []string, stderr io.Writer) (captureOptions, error) {

	var opts captureOptions
	fs := flag.NewFlagSet("debug capture", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.dest, "dest", "", "remote Proton Drive folder path (e.g. /my-files/golden)")
	fs.StringVar(&opts.outDir, "out", defaultGoldenOutDir, "output root directory for vector.json folders")
	fs.StringVar(&opts.clientLabel, "client", "", "uploading client label (e.g. web-2026-12-02 or cli-0.9.0)")
	fs.StringVar(&opts.sessionPath, "session", os.Getenv("NEUTRON_SESSION"), "path to throwaway session JSON file")
	fs.StringVar(&opts.apiURL, "api-url", "", "optional Proton API base URL override")
	fs.BoolVar(&opts.throwawayConfirmed, "throwaway-account", false, "confirm session belongs to a throwaway account")

	if err := fs.Parse(args); err != nil {
		return captureOptions{}, errorUsage(fmt.Errorf("parse debug capture flags: %w", err))
	}

	if err := validateCaptureOptions(&opts); err != nil {
		return captureOptions{}, errorUsage(err)
	}

	return opts, nil
}

// validateCaptureOptions verifies required flags for "debug capture".
func validateCaptureOptions(opts *captureOptions) error {

	if !opts.throwawayConfirmed {
		return fmt.Errorf("%w: pass --throwaway-account", errThrowawayRequired)
	}

	if strings.TrimSpace(opts.dest) == "" {
		return fmt.Errorf("%w: --dest is required", errMissingCaptureFlag)
	}

	if strings.TrimSpace(opts.clientLabel) == "" {
		return fmt.Errorf("%w: --client is required", errMissingCaptureFlag)
	}

	if strings.TrimSpace(opts.sessionPath) == "" {
		return fmt.Errorf("%w: --session or NEUTRON_SESSION is required", errMissingCaptureFlag)
	}

	return nil
}

// executeCapture logs into the throwaway session, walks to opts.dest, and
// writes one text-only vector.json per file in that folder.
func executeCapture(ctx context.Context, opts *captureOptions, stdout io.Writer) error {

	cc, rootFolder, err := initCaptureContext(ctx, opts)
	if err != nil {
		return err
	}

	targetFolder, err := walkCapturePath(ctx, &cc, &rootFolder, opts.dest)
	if err != nil {
		return err
	}

	children, err := loadAllChildren(ctx, cc.client, cc.volumeID, targetFolder.linkID)
	if err != nil {
		return err
	}

	captured, err := captureFolderFiles(ctx, &cc, &targetFolder, children, stdout)
	if err != nil {
		return err
	}

	if _, err := fmt.Fprintf(stdout, "captured %d file vectors into %s\n", captured, opts.outDir); err != nil {
		return fmt.Errorf("write capture summary: %w", err)
	}

	return nil
}

// initCaptureContext unlocks the throwaway session and root Drive folder.
func initCaptureContext(ctx context.Context, opts *captureOptions) (captureContext, captureFolder, error) {

	session, err := loadSessionFile(opts.sessionPath)
	if err != nil {
		return captureContext{}, captureFolder{}, err
	}

	defer account.ClearSession(&session)

	var apiCfg *api.ClientConfig
	if opts.apiURL != "" {
		apiCfg = &api.ClientConfig{BaseURL: opts.apiURL}
	}

	acct, err := account.NewClient(session, &account.ClientConfig{API: apiCfg})
	if err != nil {
		return captureContext{}, captureFolder{}, fmt.Errorf("create account client: %w", err)
	}

	keyrings, err := acct.Unlock(ctx)
	if err != nil {
		return captureContext{}, captureFolder{}, fmt.Errorf("unlock account keyrings: %w", err)
	}

	primaryAddr, err := keyrings.PrimaryAddress()
	if err != nil {
		return captureContext{}, captureFolder{}, fmt.Errorf("select primary address: %w", err)
	}

	signerPubArmored, err := armorPublicKey(primaryAddr.Keyring.Keys[0])
	if err != nil {
		return captureContext{}, captureFolder{}, err
	}

	client := acct.APIClient()
	model := cryptomodel.New(nil)

	myFiles, err := client.MyFiles(ctx)
	if err != nil {
		return captureContext{}, captureFolder{}, fmt.Errorf("fetch my-files: %w", err)
	}

	rootFolder, err := unlockRootFolder(model, &myFiles, primaryAddr.Keyring)
	if err != nil {
		return captureContext{}, captureFolder{}, err
	}

	cc := captureContext{
		client:           client,
		model:            model,
		volumeID:         myFiles.Volume.VolumeID,
		verifyKR:         primaryAddr.Keyring,
		signerPubArmored: signerPubArmored,
		opts:             opts,
	}

	return cc, rootFolder, nil
}

// captureFolderFiles writes one text vector.json for every active file in
// children and returns the number of files captured.
func captureFolderFiles(
	ctx context.Context,
	cc *captureContext,
	folder *captureFolder,
	children []api.LinkDetails,
	stdout io.Writer,
) (int, error) {

	captured := 0
	for i := range children {
		child := &children[i]
		if child.Link.Type != api.LinkTypeFile || child.Link.State != api.LinkStateActive {
			continue
		}

		if err := captureFileVector(ctx, cc, folder, child, stdout); err != nil {
			return captured, err
		}

		captured++
	}

	return captured, nil
}

// loadSessionFile reads and decodes a persisted throwaway account Session.
func loadSessionFile(path string) (account.Session, error) {

	//nolint:gosec // G304: user explicitly passed --session path on CLI
	raw, err := os.ReadFile(path)
	if err != nil {
		return account.Session{}, fmt.Errorf("read session file: %w", err)
	}

	defer clear(raw)

	var sess account.Session
	if err := json.Unmarshal(raw, &sess); err != nil {
		return account.Session{}, fmt.Errorf("decode session file: %w", err)
	}

	if err := sess.Validate(); err != nil {
		return account.Session{}, fmt.Errorf("validate session file: %w", err)
	}

	return sess, nil
}

// unlockRootFolder decrypts the root share key and root folder key/hashKey
// returned by GET /drive/v2/shares/my-files.
func unlockRootFolder(
	model cryptomodel.Interface,
	myFiles *api.MyFilesResponse,
	addrKR *pgp.Keyring,
) (captureFolder, error) {

	shareDec, err := model.DecryptNodeKey(&cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 myFiles.Share.Key,
		ArmoredPassphrase:          myFiles.Share.Passphrase,
		ArmoredPassphraseSignature: myFiles.Share.PassphraseSignature,
		ParentKeys:                 addrKR,
		VerifyKeys:                 addrKR,
	})
	if err != nil {
		return captureFolder{}, fmt.Errorf("unlock root share key: %w", err)
	}

	rootDec, err := model.DecryptNodeKey(&cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 myFiles.Link.Link.NodeKey,
		ArmoredPassphrase:          myFiles.Link.Link.NodePassphrase,
		ArmoredPassphraseSignature: myFiles.Link.Link.NodePassphraseSignature,
		ParentKeys:                 &pgp.Keyring{Keys: []*pgp.Key{shareDec.Key}},
		VerifyKeys:                 addrKR,
	})
	if err != nil {
		return captureFolder{}, fmt.Errorf("unlock root folder key: %w", err)
	}

	hashKey, err := decryptOptionalHashKey(model, myFiles.Link.Folder, rootDec.Key, addrKR)
	if err != nil {
		return captureFolder{}, fmt.Errorf("unlock root hash key: %w", err)
	}

	return captureFolder{
		linkID:     myFiles.Link.Link.LinkID,
		armoredKey: myFiles.Link.Link.NodeKey,
		passphrase: rootDec.Passphrase,
		key:        rootDec.Key,
		hashKey:    hashKey,
	}, nil
}

// decryptOptionalHashKey decrypts folder.NodeHashKey when present.
func decryptOptionalHashKey(
	model cryptomodel.Interface,
	folder *api.FolderInfo,
	folderKey *pgp.Key,
	verifyKR *pgp.Keyring,
) ([]byte, error) {

	if folder == nil || folder.NodeHashKey == "" {
		return nil, nil
	}

	decHK, err := model.DecryptHashKey(folder.NodeHashKey, folderKey, verifyKR)
	if err != nil {
		return nil, fmt.Errorf("decrypt hash key: %w", err)
	}

	return decHK.HashKey, nil
}

// walkCapturePath walks path segments under root by decrypting child folder
// names so capture works before the full nodes cache package lands.
func walkCapturePath(
	ctx context.Context,
	cc *captureContext,
	root *captureFolder,
	dest string,
) (captureFolder, error) {

	cur := *root
	for _, seg := range splitDrivePath(dest) {
		next, err := findChildFolder(ctx, cc, &cur, seg)
		if err != nil {
			return captureFolder{}, err
		}

		cur = next
	}

	return cur, nil
}

// splitDrivePath splits a remote path like "/my-files/golden/sub" into
// segments relative to the root folder.
func splitDrivePath(p string) []string {

	trimmed := strings.Trim(strings.TrimSpace(p), "/")
	if trimmed == "" {
		return nil
	}

	raw := strings.Split(trimmed, "/")
	if len(raw) > 0 && raw[0] == myFilesPrefix {
		raw = raw[1:]
	}

	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg != "" {
			out = append(out, seg)
		}
	}

	return out
}

// findChildFolder finds and unlocks the direct child folder named seg.
func findChildFolder(
	ctx context.Context,
	cc *captureContext,
	parent *captureFolder,
	seg string,
) (captureFolder, error) {

	children, err := loadAllChildren(ctx, cc.client, cc.volumeID, parent.linkID)
	if err != nil {
		return captureFolder{}, err
	}

	parentKR := &pgp.Keyring{Keys: []*pgp.Key{parent.key}}
	for i := range children {
		child := &children[i]
		if !matchesActiveFolder(cc.model, child, seg, parentKR, cc.verifyKR) {
			continue
		}

		return unlockChildFolder(cc.model, child, seg, parentKR, cc.verifyKR)
	}

	return captureFolder{}, fmt.Errorf("%w: folder %q", errDestNotFound, seg)
}

// matchesActiveFolder reports whether child is an active folder named seg.
func matchesActiveFolder(
	model cryptomodel.Interface,
	child *api.LinkDetails,
	seg string,
	parentKR *pgp.Keyring,
	verifyKR *pgp.Keyring,
) bool {

	if child.Link.Type != api.LinkTypeFolder || child.Link.State != api.LinkStateActive {
		return false
	}

	decName, err := model.DecryptName(&cryptomodel.DecryptNameInput{
		ArmoredName: child.Link.Name,
		ParentKeys:  parentKR,
		VerifyKeys:  verifyKR,
	})

	return err == nil && decName.Name == seg
}

// unlockChildFolder decrypts a matched child folder's node key and hash
// key.
func unlockChildFolder(
	model cryptomodel.Interface,
	child *api.LinkDetails,
	seg string,
	parentKR *pgp.Keyring,
	verifyKR *pgp.Keyring,
) (captureFolder, error) {

	decKey, err := model.DecryptNodeKey(&cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 child.Link.NodeKey,
		ArmoredPassphrase:          child.Link.NodePassphrase,
		ArmoredPassphraseSignature: child.Link.NodePassphraseSignature,
		ParentKeys:                 parentKR,
		VerifyKeys:                 verifyKR,
	})
	if err != nil {
		return captureFolder{}, fmt.Errorf("unlock folder %q: %w", seg, err)
	}

	hashKey, err := decryptOptionalHashKey(model, child.Folder, decKey.Key, verifyKR)
	if err != nil {
		return captureFolder{}, fmt.Errorf("unlock folder %q hash key: %w", seg, err)
	}

	return captureFolder{
		linkID:     child.Link.LinkID,
		armoredKey: child.Link.NodeKey,
		passphrase: decKey.Passphrase,
		key:        decKey.Key,
		hashKey:    hashKey,
	}, nil
}

// loadAllChildren paginates ListChildren and loads LinkDetails for each
// page.
func loadAllChildren(
	ctx context.Context,
	client *api.Client,
	volumeID string,
	folderID string,
) ([]api.LinkDetails, error) {

	var (
		anchor string
		all    []api.LinkDetails
	)

	for {
		page, err := client.ListChildren(ctx, volumeID, folderID, api.ListChildrenParams{AnchorID: anchor})
		if err != nil {
			return nil, fmt.Errorf("list children of %s: %w", folderID, err)
		}

		if len(page.LinkIDs) > 0 {
			loaded, lerr := client.LoadLinks(ctx, volumeID, page.LinkIDs)
			if lerr != nil {
				return nil, fmt.Errorf("load links in %s: %w", folderID, lerr)
			}

			all = append(all, loaded.Links...)
		}

		if !page.More || page.AnchorID == "" {
			break
		}

		anchor = page.AnchorID
	}

	return all, nil
}

// captureFileVector fetches one file's active revision and encrypted
// blocks, inspects its packet versions, and writes its text vector.json.
func captureFileVector(
	ctx context.Context,
	cc *captureContext,
	parent *captureFolder,
	child *api.LinkDetails,
	stdout io.Writer,
) error {

	if child.File == nil || child.File.ActiveRevision == nil {
		return fmt.Errorf("%w: file link %s", errMissingRevision, child.Link.LinkID)
	}

	fk, err := unlockFileKeys(cc.model, parent, child, cc.verifyKR)
	if err != nil {
		return err
	}

	revID := child.File.ActiveRevision.RevisionID
	revResp, err := cc.client.GetRevision(ctx, cc.volumeID, child.Link.LinkID, revID, api.GetRevisionParams{})
	if err != nil {
		return fmt.Errorf("fetch revision %q: %w", fk.name, err)
	}

	cb, err := downloadCapturedBlocks(ctx, cc, revResp.Revision.Blocks, fk.contentKey)
	if err != nil {
		return fmt.Errorf("download blocks for %q: %w", fk.name, err)
	}

	pkeskVer, pkeskDump, err := inspectContentKeyPacket(child.File.ContentKeyPacket)
	if err != nil {
		return err
	}

	vec := buildCaptureVector(cc, parent, child, &revResp.Revision, &fk, &cb, pkeskVer)
	vecPath, err := writeCaptureVector(cc.opts.outDir, &vec)
	if err != nil {
		return err
	}

	_, err = fmt.Fprintf(
		stdout,
		"captured %s (%d bytes, PKESK v%d, SEIPD v%d) -> %s\n%s",
		vec.ID,
		len(cb.plain),
		pkeskVer,
		cb.seipdVersion,
		vecPath,
		pkeskDump,
	)
	if err != nil {
		return fmt.Errorf("write capture output: %w", err)
	}

	return nil
}

// unlockFileKeys decrypts a captured file's name, node key, and content
// session key.
func unlockFileKeys(
	model cryptomodel.Interface,
	parent *captureFolder,
	child *api.LinkDetails,
	verifyKR *pgp.Keyring,
) (captureFileKeys, error) {

	parentKR := &pgp.Keyring{Keys: []*pgp.Key{parent.key}}
	decName, err := model.DecryptName(&cryptomodel.DecryptNameInput{
		ArmoredName: child.Link.Name,
		ParentKeys:  parentKR,
		VerifyKeys:  verifyKR,
	})
	if err != nil {
		return captureFileKeys{}, fmt.Errorf("decrypt file name %s: %w", child.Link.LinkID, err)
	}

	decNode, err := model.DecryptNodeKey(&cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 child.Link.NodeKey,
		ArmoredPassphrase:          child.Link.NodePassphrase,
		ArmoredPassphraseSignature: child.Link.NodePassphraseSignature,
		ParentKeys:                 parentKR,
		VerifyKeys:                 verifyKR,
	})
	if err != nil {
		return captureFileKeys{}, fmt.Errorf("unlock file key %q: %w", decName.Name, err)
	}

	decCK, err := model.DecryptContentKey(&cryptomodel.DecryptContentKeyInput{
		Base64Packet:     child.File.ContentKeyPacket,
		ArmoredSignature: child.File.ContentKeyPacketSignature,
		NodeKey:          decNode.Key,
		VerifyKeys:       verifyKR,
	})
	if err != nil {
		return captureFileKeys{}, fmt.Errorf("decrypt content key %q: %w", decName.Name, err)
	}

	return captureFileKeys{
		name:       decName.Name,
		nodeKey:    decNode.Key,
		contentKey: decCK.SessionKey,
	}, nil
}

// buildCaptureVector assembles the JSON vector payload for one captured
// file.
func buildCaptureVector(
	cc *captureContext,
	parent *captureFolder,
	child *api.LinkDetails,
	rev *api.RevisionDetails,
	fk *captureFileKeys,
	cb *captureBlocks,
	pkeskVer uint8,
) captureVector {

	//nolint:gosec // G401: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	plainSHA1 := sha1.Sum(cb.plain)
	vecID := sanitizeVectorID(cc.opts.clientLabel + "-" + fk.name)

	return captureVector{
		ID:          vecID,
		Source:      cc.opts.clientLabel,
		Description: fmt.Sprintf("Captured %s from %s (%d bytes)", fk.name, cc.opts.clientLabel, len(cb.plain)),
		Kind:        "proton-golden",
		Inputs: cryptomodel.GoldenFileInputs{
			ParentKeyArmored:                 parent.armoredKey,
			ParentPassphrase:                 parent.passphrase,
			ParentHashKeyBase64:              base64.StdEncoding.EncodeToString(parent.hashKey),
			SignerPublicKeyArmored:           cc.signerPubArmored,
			NodeKeyArmored:                   child.Link.NodeKey,
			NodePassphraseArmored:            child.Link.NodePassphrase,
			NodePassphraseSignatureArmored:   child.Link.NodePassphraseSignature,
			NameArmored:                      child.Link.Name,
			NameHash:                         child.Link.NameHash,
			ContentKeyPacketBase64:           child.File.ContentKeyPacket,
			ContentKeyPacketSignatureArmored: child.File.ContentKeyPacketSignature,
			XAttrArmored:                     rev.XAttr,
			ManifestSignatureArmored:         rev.ManifestSignature,
			Blocks:                           cb.blocks,
		},
		Expected: cryptomodel.GoldenFileExpected{
			Name:                   fk.name,
			Size:                   int64(len(cb.plain)),
			SHA1:                   hex.EncodeToString(plainSHA1[:]),
			ContentKeyPKESKVersion: pkeskVer,
			BlockSEIPDVersion:      cb.seipdVersion,
			NodeKeySupportsAEAD:    cryptomodel.KeySupportsAEAD(fk.nodeKey),
		},
	}
}

// downloadCapturedBlocks downloads and decrypts every block in order,
// returning text-encoded GoldenBlocks, concatenated plaintext, and the
// first block's SEIPD version.
func downloadCapturedBlocks(
	ctx context.Context,
	cc *captureContext,
	apiBlocks []api.BlockInfo,
	contentKey *pgp.SessionKey,
) (captureBlocks, error) {

	blocks := make([]cryptomodel.GoldenBlock, 0, len(apiBlocks))
	var (
		plainBuf bytes.Buffer
		seipdVer uint8
	)

	for _, b := range apiBlocks {
		ct, err := cc.client.DownloadBlock(ctx, b.BareURL, b.Token)
		if err != nil {
			return captureBlocks{}, fmt.Errorf("download block %d: %w", b.Index, err)
		}

		if seipdVer == 0 {
			seipdVer = detectSEIPDVersion(ct)
		}

		plain, err := cc.model.DecryptBlock(ct, contentKey)
		if err != nil {
			return captureBlocks{}, fmt.Errorf("decrypt block %d: %w", b.Index, err)
		}

		plainBuf.Write(plain)
		blocks = append(blocks, cryptomodel.GoldenBlock{
			Index:            b.Index,
			CiphertextBase64: base64.StdEncoding.EncodeToString(ct),
			HashBase64:       b.Hash,
			EncSignature:     b.EncSignature,
		})
	}

	return captureBlocks{
		blocks:       blocks,
		plain:        plainBuf.Bytes(),
		seipdVersion: seipdVer,
	}, nil
}

// detectSEIPDVersion returns the SEIPD packet version of ct, or 0 if not
// present.
func detectSEIPDVersion(ct []byte) uint8 {

	pkts, err := packet.Parse(ct)
	if err != nil || len(pkts) == 0 {
		return 0
	}

	if seipd, ok := pkts[0].(*packet.SEIPD); ok {
		return seipd.Version
	}

	return 0
}

// inspectContentKeyPacket parses a base64 ContentKeyPacket and returns its
// PKESK version and human-readable packet.Dump output.
func inspectContentKeyPacket(b64 string) (uint8, string, error) {

	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return 0, "", fmt.Errorf("decode content key packet: %w", err)
	}

	pkts, err := packet.Parse(raw)
	if err != nil {
		return 0, "", fmt.Errorf("parse content key packet: %w", err)
	}

	var ver uint8
	if len(pkts) > 0 {
		if pkesk, ok := pkts[0].(*packet.PKESK); ok {
			ver = pkesk.Version
		}
	}

	var dumpBuf bytes.Buffer
	if err := packet.Dump(&dumpBuf, raw); err != nil {
		return 0, "", fmt.Errorf("dump content key packet: %w", err)
	}

	return ver, dumpBuf.String(), nil
}

// writeCaptureVector writes vec as formatted JSON to <outDir>/<id>/vector.json.
func writeCaptureVector(outDir string, vec *captureVector) (string, error) {

	dir := filepath.Join(outDir, vec.ID)
	if err := os.MkdirAll(dir, captureDirPerm); err != nil {
		return "", fmt.Errorf("create vector dir %s: %w", dir, err)
	}

	encoded, err := json.MarshalIndent(vec, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal vector %s: %w", vec.ID, err)
	}

	encoded = append(encoded, '\n')
	path := filepath.Join(dir, "vector.json")
	if err := os.WriteFile(path, encoded, captureFilePerm); err != nil {
		return "", fmt.Errorf("write vector %s: %w", path, err)
	}

	return path, nil
}

// armorPublicKey exports the public certificate of k as ASCII armor.
func armorPublicKey(k *pgp.Key) (string, error) {

	raw, err := k.Public().Append(nil)
	if err != nil {
		return "", fmt.Errorf("serialize public key: %w", err)
	}

	armored, err := armor.Encode(&armor.Block{
		Type:     armor.TypePublicKey,
		Data:     raw,
		Checksum: true,
	})
	if err != nil {
		return "", fmt.Errorf("armor public key: %w", err)
	}

	return string(armored), nil
}

// sanitizeVectorID turns a client label and file name into a safe
// lowercase filesystem directory name.
func sanitizeVectorID(raw string) string {

	var buf strings.Builder
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			buf.WriteRune(r)
		} else {
			buf.WriteByte('-')
		}
	}

	return strings.Trim(buf.String(), "-.")
}
