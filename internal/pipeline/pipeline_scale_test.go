package pipeline_test

import (
	"context"
	"fmt"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// syntheticScanner generates a deterministic tree of dirCount directories
// each holding filesPerDir empty files on demand without touching disk inodes.
type syntheticScanner struct {
	// dirCount is the number of top-level subdirectories under root.
	dirCount int
	// filesPerDir is the number of empty files inside each subdirectory.
	filesPerDir int
	// mtime is the constant modification time assigned to generated entries.
	mtime time.Time
}

// scaleBackend implements pipeline.BackendInterface without network or crypto
// overhead while sampling runtime heap allocations across 2,000,000 files.
type scaleBackend struct {
	// nextID monotonically assigns unique node IDs.
	nextID atomic.Int64
	// peakHeap records the maximum HeapAlloc observed during the run.
	peakHeap atomic.Uint64
}

// ScanDir generates either the root directory listing of dirCount folders or
// one subdirectory's listing of filesPerDir empty files in sorted order.
func (s *syntheticScanner) ScanDir(relDir string) (walk.DirResult, error) {

	if relDir == "" {
		dirs := make([]walk.Entry, s.dirCount)
		for i := range s.dirCount {
			name := fmt.Sprintf("d%04d", i)
			dirs[i] = walk.Entry{
				Name:    name,
				RelPath: name,
				ModTime: s.mtime,
			}
		}

		return walk.DirResult{RelDir: "", Dirs: dirs}, nil
	}

	files := make([]walk.Entry, s.filesPerDir)
	for i := range s.filesPerDir {
		name := fmt.Sprintf("f%04d", i)
		files[i] = walk.Entry{
			Name:    name,
			RelPath: relDir + "/" + name,
			Size:    0,
			ModTime: s.mtime,
		}
	}

	return walk.DirResult{RelDir: relDir, Files: files}, nil
}

// ResolveDest returns a fake destination root node.
func (*scaleBackend) ResolveDest(context.Context, string, nodes.ResolveMode) (nodes.Node, error) {

	return nodes.Node{ID: "root-scale"}, nil
}

// CreateFolder returns a unique fake folder node and periodically samples
// heap usage.
func (b *scaleBackend) CreateFolder(_ context.Context, parentID, name string, _ time.Time) (nodes.Node, error) {

	id := b.nextID.Add(1)
	if id%50 == 0 {
		b.sampleHeap()
	}

	return nodes.Node{ID: "d-" + strconv.FormatInt(id, 10), ParentID: parentID, Name: name}, nil
}

// GetNode is unused in the fresh scale run.
func (*scaleBackend) GetNode(context.Context, string) (nodes.Node, error) {

	return nodes.Node{}, nil
}

// Prepare returns a ready empty-file PreparedFile without touching disk.
func (b *scaleBackend) Prepare(
	_ context.Context,
	_ string,
	name string,
	_ string,
	_ time.Time,
) (*pipeline.PreparedFile, error) {

	id := b.nextID.Add(1)
	if id%50_000 == 0 {
		b.sampleHeap()
	}

	nodeID := "f-" + strconv.FormatInt(id, 10)

	return &pipeline.PreparedFile{
		SendFunc: func(context.Context) (upload.Result, error) {
			return scaleUploadResult(nodeID, name), nil
		},
		SizeBytes: 0,
	}, nil
}

// Upload returns an instant empty-file result.
func (b *scaleBackend) Upload(
	_ context.Context,
	_ string,
	name string,
	_ string,
	_ time.Time,
) (upload.Result, error) {

	id := b.nextID.Add(1)

	return scaleUploadResult("f-"+strconv.FormatInt(id, 10), name), nil
}

// UploadRevision is unused in the fresh scale run.
func (*scaleBackend) UploadRevision(context.Context, string, string, time.Time) (upload.Result, error) {

	return upload.Result{}, nil
}

// RemoteSHA1 is unused in the fresh scale run.
func (*scaleBackend) RemoteSHA1(context.Context, string) ([20]byte, bool, error) {

	return [20]byte{}, false, nil
}

// InvalidateNode is a no-op in scaleBackend.
func (*scaleBackend) InvalidateNode(string) {}

// sampleHeap updates peakHeap with current runtime.MemStats.HeapAlloc.
func (b *scaleBackend) sampleHeap() {

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	for {
		prev := b.peakHeap.Load()
		if ms.HeapAlloc <= prev || b.peakHeap.CompareAndSwap(prev, ms.HeapAlloc) {
			return
		}
	}
}

// scaleUploadResult builds a synthetic committed empty-file result.
func scaleUploadResult(id, name string) upload.Result {

	return upload.Result{
		Node:       nodes.Node{ID: id, Name: name},
		RevisionID: "rev-1",
		Size:       0,
		SHA1:       "da39a3ee5e6b4b0d3255bfef95601890afd80709",
		Writer:     cryptomodel.WriterIdentity{Tool: "scale", Model: "openpgp-v1.5", Format: 1},
	}
}

// TestPeakHeapUnder400MiBForTwoMillionEmptyFiles verifies C3 check 7:
// syncing a generated tree of 2,000,000 empty files through the real pipeline
// and real manifest store keeps peak heap well below 400 MiB.
func TestPeakHeapUnder400MiBForTwoMillionEmptyFiles(t *testing.T) {

	t.Parallel()

	const (
		dirCount        = 2_000
		filesPerDir     = 1_000
		wantTotalFiles  = dirCount * filesPerDir
		maxPeakHeapByte = 400 << 20
	)

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("store.Close: %v", closeErr)
		}
	})

	sc := &syntheticScanner{
		dirCount:    dirCount,
		filesPerDir: filesPerDir,
		mtime:       time.Date(2026, time.December, 2, 0, 0, 0, 0, time.UTC),
	}
	bk := &scaleBackend{}

	runner, err := pipeline.New(&pipeline.Config{
		Dest:           "/my-files/scale",
		Scanner:        sc,
		Store:          st,
		Backend:        bk,
		FolderWorkers:  2,
		FileWorkers:    4,
		PrepareWorkers: 2,
	})
	if err != nil {
		t.Fatalf("pipeline.New: %v", err)
	}

	sum, err := runner.Run(t.Context())
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}

	bk.sampleHeap()

	if sum.DirsCreated != dirCount || sum.FilesUploaded != wantTotalFiles || sum.FilesFailed != 0 {
		t.Fatalf("summary = %+v, want %d dirs and %d files", sum, dirCount, wantTotalFiles)
	}

	peak := bk.peakHeap.Load()
	t.Logf("2,000,000-file run peak HeapAlloc = %.1f MiB", float64(peak)/(1<<20))
	if peak >= maxPeakHeapByte {
		t.Fatalf("peak HeapAlloc = %.1f MiB, exceeded 400 MiB limit", float64(peak)/(1<<20))
	}
}
