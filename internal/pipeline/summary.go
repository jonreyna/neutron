package pipeline

// Summary reports counters, peak buffer usage, and permanent failures from
// one [Runner.Run] execution.
type Summary struct {
	// DirsCreated counts newly created remote Drive folders.
	DirsCreated int64
	// DirsSynced counts already-known folders verified or reused from store.
	DirsSynced int64
	// DirsFailed counts folders whose creation or scan failed permanently.
	DirsFailed int64
	// FilesUploaded counts newly uploaded files.
	FilesUploaded int64
	// FilesRevised counts files updated with a new revision.
	FilesRevised int64
	// FilesAdopted counts untracked files adopted via matching remote SHA-1.
	FilesAdopted int64
	// FilesUnchanged counts tracked files skipped without opening or reading.
	FilesUnchanged int64
	// FilesSkippedConflict counts files recorded as skipped_conflict.
	FilesSkippedConflict int64
	// FilesSkippedChanged counts changed files skipped under ChangeSkip.
	FilesSkippedChanged int64
	// FilesFailed counts files that failed permanently after retries.
	FilesFailed int64
	// Excluded counts local items matched by exclude patterns.
	Excluded int64
	// NowExcluded counts previously synced records that now match excludes.
	NowExcluded int64
	// Skipped counts local items skipped by filter/walk classification.
	Skipped int64
	// LocallyDeleted counts tracked records absent locally and not excluded.
	LocallyDeleted int64
	// Trashed counts remote files and folders moved to Proton trash.
	Trashed int64
	// DeletesAborted reports whether MaxDelete stopped the deletion pass
	// before any remote items were trashed.
	DeletesAborted bool
	// EventsPolled counts Drive volume events processed before the walk.
	EventsPolled int64
	// FullVerify reports whether an expired event cursor forced a full
	// verification pass on this run.
	FullVerify bool
	// BytesUploaded counts total plaintext bytes uploaded or revised.
	BytesUploaded int64
	// PeakBufferBytes is the maximum byte budget held in flight at once.
	PeakBufferBytes int64
	// Failures lists every permanent folder or file failure in this run.
	Failures []Failure
}
