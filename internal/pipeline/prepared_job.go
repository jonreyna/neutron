package pipeline

// preparedJob passes a prepared small file, a streaming large file, or a
// revision upload from the prepare stage to a send worker along with its
// reserved byte budget.
type preparedJob struct {
	// task describes the local file and manifest state.
	task fileTask
	// prepared holds the encrypted small file when ready to Send.
	prepared *PreparedFile
	// reserved is the byte budget acquired from Runner.budget to release
	// once sending completes.
	reserved int64
	// targetNodeID is set when uploading a new revision to an existing file.
	targetNodeID string
	// localSHA1 holds the precomputed local SHA-1 when hasSHA1 is true.
	localSHA1 [20]byte
	// hasSHA1 reports whether localSHA1 was computed during prepare.
	hasSHA1 bool
	// stream reports that the send worker should call Upload instead of Send.
	stream bool
}
