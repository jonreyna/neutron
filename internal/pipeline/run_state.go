package pipeline

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/events"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/syncx"
)

// runState holds per-run queues, byte budget, counters, fatal stop state,
// and deferred ErrFileChanged retries for one [Runner.Run] call.
type runState struct {
	// dirs is the LIFO directory work queue.
	dirs *dirQueue
	// prepCh carries accepted file tasks to prepare workers.
	prepCh chan fileTask
	// sendCh carries prepared or streaming jobs to send workers.
	sendCh chan preparedJob
	// budget bounds total prepared and streaming bytes in flight.
	budget *syncx.Weighted
	// cancel terminates all workers on fatal quota or CAPTCHA stops.
	cancel context.CancelFunc

	// fatalMu guards fatalErr.
	fatalMu sync.Mutex
	// fatalErr holds the first fatal error (quota or human verification).
	fatalErr error

	// failMu guards failures.
	failMu sync.Mutex
	// failures collects permanent folder and file errors.
	failures []Failure

	// changedMu guards changedRetries.
	changedMu sync.Mutex
	// changedRetries queues ErrFileChanged files for one end-of-run retry.
	changedRetries []fileTask

	// writerMu guards writerIDs and externalWriterID.
	writerMu sync.Mutex
	// writerIDs caches registered store writer IDs by WriterIdentity.
	writerIDs map[cryptomodel.WriterIdentity]uint32
	// externalWriterID caches the registered "external" adoption writer ID.
	externalWriterID uint32

	// verifyAll forces one full destination verification when the saved
	// event cursor expired before the walk.
	verifyAll bool
	// runStartCursor records the volume event cursor immediately before
	// this run's walk began.
	runStartCursor string

	// deleteMu guards deleteCandidates.
	deleteMu sync.Mutex
	// deleteCandidates holds locally deleted tracked items for rule 5.
	deleteCandidates []store.Entry

	// ownMu guards ownTouched.
	ownMu sync.Mutex
	// ownTouched records remote node IDs created, revised, or trashed by
	// this run so post-run cursor advancement ignores our own writes.
	ownTouched map[string]struct{}

	// dirsCreated counts newly created remote folders.
	dirsCreated atomic.Int64
	// dirsSynced counts reused existing remote folders.
	dirsSynced atomic.Int64
	// dirsFailed counts permanently failed folders.
	dirsFailed atomic.Int64
	// filesUploaded counts newly uploaded files.
	filesUploaded atomic.Int64
	// filesRevised counts files updated with a new revision.
	filesRevised atomic.Int64
	// filesAdopted counts untracked files adopted via matching SHA-1.
	filesAdopted atomic.Int64
	// filesUnchanged counts skipped unchanged files.
	filesUnchanged atomic.Int64
	// filesSkippedConflict counts skipped conflict files.
	filesSkippedConflict atomic.Int64
	// filesSkippedChanged counts modified files skipped by ChangeSkip.
	filesSkippedChanged atomic.Int64
	// filesFailed counts permanently failed files.
	filesFailed atomic.Int64
	// excluded counts excluded local entries.
	excluded atomic.Int64
	// nowExcluded counts previously tracked entries now excluded.
	nowExcluded atomic.Int64
	// skipped counts skipped local entries.
	skipped atomic.Int64
	// locallyDeleted counts tracked records absent locally.
	locallyDeleted atomic.Int64
	// trashed counts remote items moved to Proton Drive trash.
	trashed atomic.Int64
	// deletesAborted reports whether MaxDelete aborted the deletion pass.
	deletesAborted atomic.Bool
	// eventsPolled counts Drive events fetched in rule 0.
	eventsPolled atomic.Int64
	// fullVerify reports whether cursor expiry triggered full verification.
	fullVerify atomic.Bool
	// bytesUploaded counts total plaintext bytes uploaded or revised.
	bytesUploaded atomic.Int64
	// peakBufferBytes records the high-water mark of budget.Used().
	peakBufferBytes atomic.Int64
}

// maxOwnTouched caps the in-memory set of node IDs written during one run so
// multi-million-file syncs stay strictly bounded in heap memory. Beyond the
// cap, concurrent post-run events fall back conservatively to dirty checks.
const maxOwnTouched = 50_000

// tripFatal records the first fatal error (quota or CAPTCHA), closes the
// directory queue, and cancels the run context immediately.
func (st *runState) tripFatal(err error) {

	st.fatalMu.Lock()
	if st.fatalErr == nil {
		st.fatalErr = err
	}

	st.fatalMu.Unlock()
	st.dirs.close()
	st.cancel()
}

// fatal returns the recorded fatal error, or nil if none occurred.
func (st *runState) fatal() error {

	st.fatalMu.Lock()
	err := st.fatalErr
	st.fatalMu.Unlock()

	return err
}

// recordPeakBudget updates peakBufferBytes if budget.Used() set a new high.
func (st *runState) recordPeakBudget() {

	used := st.budget.Used()
	for {
		prev := st.peakBufferBytes.Load()
		if used <= prev || st.peakBufferBytes.CompareAndSwap(prev, used) {
			return
		}
	}
}

// addFailure appends f to the run's permanent failure list.
func (st *runState) addFailure(f Failure) {

	st.failMu.Lock()
	st.failures = append(st.failures, f)
	st.failMu.Unlock()
}

// deferChanged queues task for a single end-of-run retry after ErrFileChanged.
func (st *runState) deferChanged(task *fileTask) {

	st.changedMu.Lock()
	st.changedRetries = append(st.changedRetries, *task)
	st.changedMu.Unlock()
}

// addDeleteCandidates appends locally deleted tracked entries that have a
// remote node ID and are not already marked trashed.
func (st *runState) addDeleteCandidates(entries []store.Entry) {

	st.deleteMu.Lock()
	for i := range entries {
		e := entries[i]
		if e.Record.NodeID == "" || e.Record.Status == store.StatusTrashed {
			continue
		}

		st.deleteCandidates = append(st.deleteCandidates, e)
	}

	st.deleteMu.Unlock()
}

// takeDeleteCandidates returns and clears the collected rule-5 candidates.
func (st *runState) takeDeleteCandidates() []store.Entry {

	st.deleteMu.Lock()
	out := st.deleteCandidates
	st.deleteCandidates = nil
	st.deleteMu.Unlock()

	return out
}

// markOwnTouched records nodeID as written by this run up to maxOwnTouched.
func (st *runState) markOwnTouched(nodeID string) {

	if nodeID == "" || st.ownTouched == nil {
		return
	}

	st.ownMu.Lock()
	if len(st.ownTouched) < maxOwnTouched {
		st.ownTouched[nodeID] = struct{}{}
	}

	st.ownMu.Unlock()
}

// filterExternalEventIDs returns unique LinkIDs from evs that were not
// produced by this run's own writes.
func (st *runState) filterExternalEventIDs(evs []events.Event) []string {

	st.ownMu.Lock()
	defer st.ownMu.Unlock()

	var out []string
	for _, ev := range evs {
		if ev.LinkID == "" {
			continue
		}

		if _, own := st.ownTouched[ev.LinkID]; own {
			continue
		}

		out = append(out, ev.LinkID)
	}

	return out
}

// snapshot builds the final [Summary] from st's counters and failures.
func (st *runState) snapshot() Summary {

	st.failMu.Lock()
	fails := make([]Failure, len(st.failures))
	copy(fails, st.failures)
	st.failMu.Unlock()

	return Summary{
		DirsCreated:          st.dirsCreated.Load(),
		DirsSynced:           st.dirsSynced.Load(),
		DirsFailed:           st.dirsFailed.Load(),
		FilesUploaded:        st.filesUploaded.Load(),
		FilesRevised:         st.filesRevised.Load(),
		FilesAdopted:         st.filesAdopted.Load(),
		FilesUnchanged:       st.filesUnchanged.Load(),
		FilesSkippedConflict: st.filesSkippedConflict.Load(),
		FilesSkippedChanged:  st.filesSkippedChanged.Load(),
		FilesFailed:          st.filesFailed.Load(),
		Excluded:             st.excluded.Load(),
		NowExcluded:          st.nowExcluded.Load(),
		Skipped:              st.skipped.Load(),
		LocallyDeleted:       st.locallyDeleted.Load(),
		Trashed:              st.trashed.Load(),
		DeletesAborted:       st.deletesAborted.Load(),
		EventsPolled:         st.eventsPolled.Load(),
		FullVerify:           st.fullVerify.Load(),
		BytesUploaded:        st.bytesUploaded.Load(),
		PeakBufferBytes:      st.peakBufferBytes.Load(),
		Failures:             fails,
	}
}
