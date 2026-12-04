package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/store"
)

// cliRunResult bundles stdout, stderr, mapped exit code, and error for CLI
// test invocations.
type cliRunResult struct {
	// stdout holds captured command stdout.
	stdout string
	// stderr holds captured command stderr.
	stderr string
	// code is exitCodeOf(err).
	code int
	// err is the raw error returned by run.
	err error
}

// formatZeroModel wraps [cryptomodel.Model] with the deliberate test-only
// "format 0" bug: it writes XAttr without OpenPGP compression.
type formatZeroModel struct {
	*cryptomodel.Model
}

// WriterFormatVersion reports format 0 so uploads record the known-bad test
// writer.
func (*formatZeroModel) WriterFormatVersion() int { return 0 }

// EncryptXAttr intentionally omits OpenPGP compression to simulate the
// C8 fake crypto bug.
func (*formatZeroModel) EncryptXAttr(in *cryptomodel.EncryptXAttrInput) (string, error) {

	rawJSON, err := cryptomodel.EncodeXAttr(in.XAttr)
	if err != nil {
		return "", fmt.Errorf("encode format-0 xattr: %w", err)
	}

	raw, err := pgp.Encrypt(rand.Reader, rawJSON, &pgp.Encryption{
		Recipients:  []*pgp.Key{in.NodeKey.Public()},
		Signer:      in.SigningKey,
		Compression: packet.CompressionUncompressed,
		Time:        time.Now().UTC(),
	})
	if err != nil {
		return "", fmt.Errorf("encrypt format-0 xattr: %w", err)
	}

	armored, err := armor.Encode(&armor.Block{Type: armor.TypeMessage, Data: raw})
	if err != nil {
		return "", fmt.Errorf("armor format-0 xattr: %w", err)
	}

	return string(armored), nil
}

// TestVerifyRepairFakeBugAndStateSnapshot exercises all eight C8 fake-bug
// checks plus --verify-sample and state snapshot restore.
func TestVerifyRepairFakeBugAndStateSnapshot(t *testing.T) {

	t.Parallel()

	fx := newSyncCLIFixture(t)
	ctx := t.Context()

	// Seed 4 files using the buggy format-0 writer (uncompressed XAttr) while
	// drivetest is in test mode accepting uncompressed XAttr, and prove
	// strict validation rejects uncompressed XAttr outside test mode.
	nodesStore, badWriterID, ids := seedFormatZeroFiles(ctx, t, fx)

	quirkRev := cryptomodel.Quirk{
		BugID:       "crypto-0000",
		Model:       cryptomodel.CurrentModelID,
		MinFormat:   0,
		MaxFormat:   0,
		Impact:      "uncompressed xattr",
		ReaderQuirk: cryptomodel.QuirkUncompressedXAttr,
		RepairMode:  cryptomodel.RepairModeRevision,
	}
	quirkReplace := quirkRev
	quirkReplace.BugID = "crypto-0001"
	quirkReplace.RepairMode = cryptomodel.RepairModeReplace

	// Check 2: sync warns with the exact affected count (4 files).
	assertKnownBadStartupWarning(ctx, t, fx, []cryptomodel.Quirk{quirkRev})

	// Normal verify fails on format-0 uncompressed XAttr files.
	failVerify := fx.runWithQuirks(
		ctx,
		nil,
		"verify",
		"--profile", fx.prof.Name,
		"--all",
		"--api-url", fx.srv.URL(),
	)
	if failVerify.err == nil {
		t.Fatal("verify on format-0 uncompressed XAttr succeeded, want failure")
	}

	// Check 3: repair --dry-run lists all 4 files without mutating anything.
	assertRepairDryRun(ctx, t, fx, []cryptomodel.Quirk{quirkRev}, badWriterID)

	// Prepare the 4 files for checks 4, 5, 6, and 7:
	// - local-ok.txt: local file still present and matching (check 4).
	// - remote-quirk.txt: local file removed, remote readable via quirk (check 5).
	// - unrecoverable.txt: local file removed, remote block corrupted (check 7).
	// - replace-me.txt: repaired separately in replace mode (check 6).
	if err := os.Remove(filepath.Join(fx.sourceDir, "remote-quirk.txt")); err != nil {
		t.Fatalf("remove remote-quirk.txt: %v", err)
	}

	if err := os.Remove(filepath.Join(fx.sourceDir, "unrecoverable.txt")); err != nil {
		t.Fatalf("remove unrecoverable.txt: %v", err)
	}

	if !fx.srv.CorruptBlock(ids["unrecoverable.txt"], "", 1) {
		t.Fatal("CorruptBlock returned false")
	}

	// Checks 4, 5, 7: run repair in revision mode (re-enable strict XAttr check
	// so only format-1 compressed XAttr commits succeed!).
	repairRes := fx.runWithQuirks(
		ctx,
		[]cryptomodel.Quirk{quirkRev},
		"repair",
		"--profile", fx.prof.Name,
		"--bug", "crypto-0000",
		"--source", fx.sourceDir,
		"--api-url", fx.srv.URL(),
	)
	if repairRes.err == nil || repairRes.code == 0 {
		t.Fatalf("expected non-zero exit due to unrecoverable file: out=%q err=%q", repairRes.stdout, repairRes.stderr)
	}

	if !strings.Contains(repairRes.stdout, "repaired 3 files (2 local, 1 via quirk), unrecoverable 1, failed 0") {
		t.Fatalf("repair stdout = %q, want 3 repaired (2 local, 1 quirk) and 1 unrecoverable", repairRes.stdout)
	}

	if !strings.Contains(repairRes.stderr, "reported unrecoverable unrecoverable.txt") {
		t.Fatalf("repair stderr = %q, want unrecoverable report", repairRes.stderr)
	}

	// Check 6: re-tag replace-me.txt back to badWriterID and repair in replace
	// mode, confirming the old node is trashed and a new active node replaces it.
	assertReplaceModeRepair(ctx, t, fx, nodesStore, badWriterID, ids["replace-me.txt"], &quirkReplace)

	// Check 8: verify --writer <newWriterID> passes and store shows the new writer.
	newWriterID := findCurrentWriterID(t, fx.prof.StateDir)
	verifyRes := fx.runWithQuirks(
		ctx,
		nil,
		"verify",
		"--profile", fx.prof.Name,
		"--all",
		"--writer", strconv.FormatUint(uint64(newWriterID), decimalBase),
		"--api-url", fx.srv.URL(),
	)
	if verifyRes.err != nil || verifyRes.code != 0 {
		t.Fatalf(
			"verify --writer %d failed: code=%d err=%v out=%q",
			newWriterID,
			verifyRes.code,
			verifyRes.err,
			verifyRes.stdout,
		)
	}

	if !strings.Contains(verifyRes.stdout, "verified 3 files, failed 0") {
		t.Fatalf("verify stdout = %q, want verified 3 files, failed 0", verifyRes.stdout)
	}

	// Bonus C8 checks: sync --verify-sample 100 and restore --state on a clean
	// profile directory rebuilds a store passing manifest check.
	assertVerifySampleAndStateSnapshotRestore(ctx, t, fx)
}

// seedFormatZeroFiles uploads 4 files using formatZeroModel while drivetest
// temporarily accepts uncompressed XAttr, and verifies drivetest rejects it
// once test mode is turned off.
func seedFormatZeroFiles(
	ctx context.Context,
	t *testing.T,
	fx *syncCLIFixture,
) (*nodes.Store, uint32, map[string]string) {

	t.Helper()

	sess, err := fx.prof.ReadSession(ctx)
	if err != nil {
		t.Fatalf("ReadSession: %v", err)
	}
	t.Cleanup(func() { account.ClearSession(&sess) })

	apiClient := fx.srv.Client(&api.ClientConfig{
		Credentials: api.Credentials{UID: sess.UID, AccessToken: sess.AccessToken},
	})
	kr, err := account.Unlock(ctx, apiClient, sess.KeyPassphrase)
	if err != nil {
		t.Fatalf("account.Unlock: %v", err)
	}

	nodesStore, err := nodes.New(&nodes.Config{API: apiClient, Keyrings: kr})
	if err != nil {
		t.Fatalf("nodes.New: %v", err)
	}

	destFolder, err := nodesStore.Resolve(ctx, "/my-files/c8-repair", nodes.ResolveCreate)
	if err != nil {
		t.Fatalf("Resolve dest: %v", err)
	}

	badModel := &formatZeroModel{Model: cryptomodel.New(nil)}
	badUploader, err := upload.New(&upload.Config{
		API:       apiClient,
		Nodes:     nodesStore,
		Crypto:    badModel,
		ClientUID: "format-zero-uploader",
		Tool:      "neutron-old",
	})
	if err != nil {
		t.Fatalf("upload.New(format0): %v", err)
	}

	// Prove drivetest rejects uncompressed XAttr when strict validator is on.
	rejectUncompressed := func(linkID, xattr string) error {
		entry, getErr := nodesStore.GetEntry(ctx, linkID)
		if getErr != nil {
			return fmt.Errorf("validator get entry: %w", getErr)
		}

		_, decErr := cryptomodel.New(nil).DecryptXAttr(&cryptomodel.DecryptXAttrInput{
			ArmoredXAttr:      xattr,
			NodeKey:           entry.Keys.Key,
			RequireCompressed: true,
		})
		if decErr != nil {
			return fmt.Errorf("validator xattr check: %w", decErr)
		}

		return nil
	}
	fx.srv.SetXAttrValidator(rejectUncompressed)

	probePath := filepath.Join(t.TempDir(), "rejected.txt")
	if writeErr := os.WriteFile(probePath, []byte("must fail"), 0o600); writeErr != nil {
		t.Fatalf("WriteFile probe: %v", writeErr)
	}

	pf, err := os.Open(probePath)
	if err != nil {
		t.Fatalf("Open probe: %v", err)
	}

	_, rejErr := badUploader.Upload(ctx, destFolder.ID, "rejected.txt", pf, nil)
	if closeErr := pf.Close(); closeErr != nil {
		t.Fatalf("close probe: %v", closeErr)
	}

	if rejErr == nil {
		t.Fatal("expected drivetest to reject uncompressed XAttr outside test mode")
	}

	// Enable test mode to seed the 4 format-0 files, then re-enable strictness.
	fx.srv.SetXAttrValidator(nil)

	st, err := store.Open(fx.prof.StateDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	meta := st.Meta()
	meta.DestRootID = destFolder.ID
	if metaErr := st.SetMeta(&meta); metaErr != nil {
		t.Fatalf("SetMeta: %v", metaErr)
	}

	badID, err := st.RegisterWriter(store.WriterInfo{
		Tool:   "neutron-old",
		Model:  cryptomodel.CurrentModelID,
		Format: 0,
	})
	if err != nil {
		t.Fatalf("RegisterWriter: %v", err)
	}

	files := map[string]string{
		"local-ok.txt":      "repaired from local disk",
		"remote-quirk.txt":  "repaired via quirk reader",
		"replace-me.txt":    "repaired via replace mode",
		"unrecoverable.txt": "lost locally and corrupted remotely",
	}
	ids := make(map[string]string, len(files))

	for name, body := range files {
		localPath := filepath.Join(fx.sourceDir, name)
		if writeErr := os.WriteFile(localPath, []byte(body), 0o600); writeErr != nil {
			t.Fatalf("WriteFile %s: %v", name, writeErr)
		}

		f, openErr := os.Open(localPath)
		if openErr != nil {
			t.Fatalf("Open %s: %v", name, openErr)
		}

		res, upErr := badUploader.Upload(ctx, destFolder.ID, name, f, nil)
		if closeErr := f.Close(); closeErr != nil {
			t.Fatalf("close %s: %v", name, closeErr)
		}

		if upErr != nil {
			t.Fatalf("seed upload %s: %v", name, upErr)
		}

		info, statErr := os.Stat(localPath)
		if statErr != nil {
			t.Fatalf("Stat %s: %v", name, statErr)
		}

		var sum [20]byte
		hexSum, hashErr := fileSHA1Hex(localPath)
		if hashErr != nil {
			t.Fatalf("fileSHA1Hex %s: %v", name, hashErr)
		}

		copy(sum[:], mustDecodeHex(t, hexSum))
		rec := store.Record{
			Kind:      store.KindFile,
			Size:      info.Size(),
			MtimeSec:  info.ModTime().Unix(),
			MtimeNsec: int32(info.ModTime().Nanosecond()), //nolint:gosec // G115: bounded nanoseconds
			HasSHA1:   true,
			SHA1:      sum,
			NodeID:    res.Node.ID,
			Status:    store.StatusSynced,
			WriterID:  badID,
		}
		if putErr := st.Put("", name, &rec); putErr != nil {
			t.Fatalf("store.Put %s: %v", name, putErr)
		}

		ids[name] = res.Node.ID
	}

	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	// Re-enable strict compressed-XAttr enforcement on drivetest.
	fx.srv.SetXAttrValidator(rejectUncompressed)

	return nodesStore, badID, ids
}

// assertKnownBadStartupWarning checks C8 check 2: sync warns with the exact
// count of affected format-0 files.
func assertKnownBadStartupWarning(
	ctx context.Context,
	t *testing.T,
	fx *syncCLIFixture,
	quirks []cryptomodel.Quirk,
) {

	t.Helper()

	res := fx.runWithQuirks(
		ctx,
		quirks,
		"sync",
		"--profile", fx.prof.Name,
		"--source", fx.sourceDir,
		"--dest", "/my-files/c8-repair",
		"--dry-run",
		"--api-url", fx.srv.URL(),
	)
	if res.err != nil || res.code != 0 {
		t.Fatalf("dry-run sync failed: code=%d err=%v", res.code, res.err)
	}

	wantWarn := "found 4 files written by format 0, affected by bug crypto-0000; run neutron repair --bug crypto-0000"
	if !strings.Contains(res.stderr, wantWarn) {
		t.Fatalf("stderr = %q, want %q", res.stderr, wantWarn)
	}
}

// assertRepairDryRun checks C8 check 3: repair --dry-run lists all 4 files
// without changing store records.
func assertRepairDryRun(
	ctx context.Context,
	t *testing.T,
	fx *syncCLIFixture,
	quirks []cryptomodel.Quirk,
	badWriterID uint32,
) {

	t.Helper()

	res := fx.runWithQuirks(
		ctx,
		quirks,
		"repair",
		"--profile", fx.prof.Name,
		"--bug", "crypto-0000",
		"--dry-run",
		"--api-url", fx.srv.URL(),
	)
	if res.err != nil || res.code != 0 {
		t.Fatalf("repair --dry-run failed: code=%d err=%v", res.code, res.err)
	}

	if !strings.Contains(res.stdout, "listed 4 affected files for repair (dry run)") {
		t.Fatalf("repair --dry-run stdout = %q, want 4 affected files", res.stdout)
	}

	st, err := store.Open(fx.prof.StateDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	rec, err := st.Get("", "local-ok.txt")
	if err != nil || rec.WriterID != badWriterID {
		t.Fatalf("dry run modified store record: rec=%+v err=%v", rec, err)
	}
}

// assertReplaceModeRepair verifies C8 check 6: replace mode trashes the old
// node (leaving it recoverable in trash) and uploads a fresh replacement.
func assertReplaceModeRepair(
	ctx context.Context,
	t *testing.T,
	fx *syncCLIFixture,
	nodesStore *nodes.Store,
	badWriterID uint32,
	oldNodeID string,
	quirkReplace *cryptomodel.Quirk,
) {

	t.Helper()

	st, err := store.Open(fx.prof.StateDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	rec, err := st.Get("", "replace-me.txt")
	if err != nil {
		t.Fatalf("store.Get replace-me.txt: %v", err)
	}

	rec.WriterID = badWriterID
	if putErr := st.Put("", "replace-me.txt", &rec); putErr != nil {
		t.Fatalf("store.Put replace-me.txt: %v", putErr)
	}

	if delErr := st.Delete("", "unrecoverable.txt"); delErr != nil {
		t.Fatalf("store.Delete unrecoverable.txt: %v", delErr)
	}

	if closeErr := st.Close(); closeErr != nil {
		t.Fatalf("store.Close: %v", closeErr)
	}

	res := fx.runWithQuirks(
		ctx,
		[]cryptomodel.Quirk{*quirkReplace},
		"repair",
		"--profile", fx.prof.Name,
		"--bug", quirkReplace.BugID,
		"--source", fx.sourceDir,
		"--api-url", fx.srv.URL(),
	)
	if res.err != nil || res.code != 0 {
		t.Fatalf("replace repair failed: code=%d err=%v out=%q errOut=%q", res.code, res.err, res.stdout, res.stderr)
	}

	nodesStore.Invalidate(oldNodeID)
	oldNode, err := nodesStore.Get(ctx, oldNodeID)
	if err != nil {
		t.Fatalf("Get old trashed node: %v", err)
	}

	if oldNode.State != api.LinkStateTrashed {
		t.Fatalf("old node state = %v, want LinkStateTrashed", oldNode.State)
	}

	st2, err := store.Open(fx.prof.StateDir)
	if err != nil {
		t.Fatalf("store.Open after replace: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st2.Close(); closeErr != nil {
			t.Errorf("close store2: %v", closeErr)
		}
	})

	newRec, err := st2.Get("", "replace-me.txt")
	if err != nil || newRec.NodeID == oldNodeID || newRec.WriterID == badWriterID {
		t.Fatalf("replaced record = %+v (err=%v), want new NodeID and new WriterID", newRec, err)
	}
}

// assertVerifySampleAndStateSnapshotRestore tests sync --verify-sample 100,
// automatic state snapshot upload (excluding session.json), and restore --state
// into a clean state directory passing manifest check.
func assertVerifySampleAndStateSnapshotRestore(ctx context.Context, t *testing.T, fx *syncCLIFixture) {

	t.Helper()

	freshSrc := t.TempDir()
	if err := os.WriteFile(filepath.Join(freshSrc, "sample.txt"), []byte("verify sample payload"), 0o600); err != nil {
		t.Fatalf("WriteFile sample.txt: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(freshSrc, ".neutron-state"), 0o750); err != nil {
		t.Fatalf("MkdirAll .neutron-state: %v", err)
	}

	if err := os.WriteFile(filepath.Join(freshSrc, ".neutron-state", "ignored.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile ignored: %v", err)
	}

	syncRes := fx.runWithQuirks(
		ctx,
		nil,
		"sync",
		"--profile", fx.prof.Name,
		"--source", freshSrc,
		"--dest", "/my-files/c8-snap",
		"--verify-sample", "100",
		"--api-url", fx.srv.URL(),
	)
	if syncRes.err != nil || syncRes.code != 0 {
		t.Fatalf("sync --verify-sample 100 failed: code=%d err=%v out=%q", syncRes.code, syncRes.err, syncRes.stdout)
	}

	if !strings.Contains(syncRes.stdout, "uploaded 1 files") || !strings.Contains(syncRes.stdout, "excluded 1") {
		t.Fatalf("sync output = %q, want uploaded 1 and excluded 1 (.neutron-state/)", syncRes.stdout)
	}

	for _, name := range stateSnapshotFiles() {
		removeBestEffort(filepath.Join(fx.prof.StateDir, name))
	}

	restoreRes := fx.runWithQuirks(
		ctx,
		nil,
		"restore",
		"--state",
		"--profile", fx.prof.Name,
		"--api-url", fx.srv.URL(),
	)
	if restoreRes.err != nil || restoreRes.code != 0 {
		t.Fatalf("restore --state failed: code=%d err=%v out=%q", restoreRes.code, restoreRes.err, restoreRes.stdout)
	}

	checkRes := fx.runWithQuirks(ctx, nil, "manifest", "check", "--profile", fx.prof.Name)
	if checkRes.err != nil || checkRes.code != 0 {
		t.Fatalf("manifest check after restore --state failed: code=%d err=%v out=%q", checkRes.code, checkRes.err, checkRes.stdout)
	}
}

// runWithQuirks invokes the CLI with optional custom quirks and returns the
// captured cliRunResult.
func (fx *syncCLIFixture) runWithQuirks(
	ctx context.Context,
	quirks []cryptomodel.Quirk,
	args ...string,
) cliRunResult {

	var stdout, stderr bytes.Buffer
	err := run(ctx, args, &process{
		stdout: &stdout,
		stderr: &stderr,
		getenv: func(k string) string { return fx.env[k] },
		quirks: quirks,
	})

	return cliRunResult{
		stdout: stdout.String(),
		stderr: stderr.String(),
		code:   exitCodeOf(err),
		err:    err,
	}
}

// findCurrentWriterID returns the WriterID for format 1 in stateDir.
func findCurrentWriterID(t *testing.T, stateDir string) uint32 {

	t.Helper()

	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	for _, w := range st.Writers() {
		if !w.External && w.Format == cryptomodel.CurrentWriterFormatVersion {
			return w.ID
		}
	}

	t.Fatalf("no format-%d writer registered in %+v", cryptomodel.CurrentWriterFormatVersion, st.Writers())

	return 0
}

// mustDecodeHex decodes a hex string or fails the test.
func mustDecodeHex(t *testing.T, s string) []byte {

	t.Helper()

	out := make([]byte, 0, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		v, err := strconv.ParseUint(s[i:i+2], 16, 8)
		if err != nil {
			t.Fatalf("decode hex %q: %v", s, err)
		}

		out = append(out, byte(v))
	}

	return out
}
