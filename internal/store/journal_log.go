package store

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sync"
	"time"
)

// journalLog owns the append-only journal file and runs one background
// writer goroutine that batches writes and calls fsync every 200 records
// or 250 ms, and on flush or shutdown.
type journalLog struct {
	// path is the full path to the journal file.
	path string
	// file is the open append handle, owned exclusively by the writer loop
	// while running.
	file *os.File
	// buf buffers writes to file before fsync.
	buf *bufio.Writer
	// reqCh delivers append, flush and stop commands to the writer loop.
	reqCh chan journalReq
	// done closes when the writer loop exits.
	done chan struct{}
	// errMu protects stickyErr.
	errMu sync.Mutex
	// stickyErr records the first I/O failure from the background loop.
	stickyErr error
}

// Journal durability and buffering parameters.
const (
	// journalSyncRecords triggers fsync after this many unsynced records.
	journalSyncRecords = 200
	// journalSyncInterval triggers fsync after this elapsed time.
	journalSyncInterval = 250 * time.Millisecond
	// journalQueueDepth is the channel buffer size for journal requests.
	journalQueueDepth = 256
	// journalBufSize is the bufio write buffer size (64 KiB).
	journalBufSize = 64 << 10
)

// openJournal replays any existing journal at path into mem (truncating a
// damaged tail on crash recovery), opens the file for appending, and starts
// the background writer goroutine.
func openJournal(path string, mem *memJournal, crcTable *crc32.Table) (*journalLog, int64, error) {

	//nolint:gosec // G304: path is the journal file inside the opened store directory
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, filePerm)
	if err != nil {
		return nil, 0, fmt.Errorf("open journal: %w", err)
	}

	goodOffset, err := recoverJournal(f, mem, crcTable)
	if err != nil {
		return nil, 0, errors.Join(err, f.Close())
	}

	if _, err := f.Seek(goodOffset, io.SeekStart); err != nil {
		return nil, 0, errors.Join(fmt.Errorf("seek journal: %w", err), f.Close())
	}

	jl := &journalLog{
		path:  path,
		file:  f,
		buf:   bufio.NewWriterSize(f, journalBufSize),
		reqCh: make(chan journalReq, journalQueueDepth),
		done:  make(chan struct{}),
	}

	go jl.loop()

	return jl, goodOffset, nil
}

// recoverJournal replays CRC-32C framed mutations from f into mem,
// truncating and fsyncing any damaged tail back to the last good frame.
func recoverJournal(f *os.File, mem *memJournal, crcTable *crc32.Table) (int64, error) {

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("rewind journal: %w", err)
	}

	offset, err := scanJournalFrames(bufio.NewReaderSize(f, journalBufSize), mem, crcTable)
	if err != nil {
		return truncateJournalTail(f, offset)
	}

	return offset, nil
}

// verifyJournal checks every CRC-32C frame and payload in f without
// modifying the file.
func verifyJournal(f *os.File, crcTable *crc32.Table) error {

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind journal: %w", err)
	}

	offset, err := scanJournalFrames(bufio.NewReaderSize(f, journalBufSize), nil, crcTable)
	if err != nil {
		return fmt.Errorf("journal offset %d: %w", offset, err)
	}

	return nil
}

// scanJournalFrames reads and applies CRC-32C frames from r into mem (when
// non-nil), returning the byte offset of the last good frame.
func scanJournalFrames(r *bufio.Reader, mem *memJournal, crcTable *crc32.Table) (int64, error) {

	var offset int64

	for {
		frameLen, done, err := replayOneFrame(r, mem, crcTable)
		if done {
			return offset, nil
		}

		if err != nil {
			return offset, err
		}

		offset += frameLen
	}
}

// replayOneFrame reads and applies a single journal frame, returning
// done=true on a clean [io.EOF].
func replayOneFrame(r *bufio.Reader, mem *memJournal, crcTable *crc32.Table) (int64, bool, error) {

	payload, frameLen, err := readJournalFrame(r, crcTable)
	if errors.Is(err, io.EOF) {
		return 0, true, nil
	}

	if err != nil {
		return 0, false, err
	}

	if err := applyJournalPayload(payload, mem); err != nil {
		return 0, false, err
	}

	return frameLen, false, nil
}

// truncateJournalTail truncates f to goodOffset and fsyncs it during crash
// recovery.
func truncateJournalTail(f *os.File, goodOffset int64) (int64, error) {

	if err := f.Truncate(goodOffset); err != nil {
		return 0, fmt.Errorf("truncate damaged journal tail: %w", err)
	}

	if err := f.Sync(); err != nil {
		return 0, fmt.Errorf("sync truncated journal: %w", err)
	}

	return goodOffset, nil
}

// readJournalFrame reads one length-and-CRC-32C-framed payload from r. It
// returns [io.EOF] only when cleanly positioned at EOF before any header
// byte.
func readJournalFrame(r *bufio.Reader, crcTable *crc32.Table) ([]byte, int64, error) {

	var hdr [journalHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, 0, io.EOF
		}

		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, 0, fmt.Errorf("%w: truncated journal header", ErrCorrupt)
		}

		return nil, 0, fmt.Errorf("read journal header: %w", err)
	}

	payloadLen := binary.LittleEndian.Uint32(hdr[:4])
	wantCRC := binary.LittleEndian.Uint32(hdr[4:journalHeaderSize])

	if payloadLen == 0 || payloadLen > maxJournalPayload {
		return nil, 0, fmt.Errorf("%w: invalid journal payload length %d", ErrCorrupt, payloadLen)
	}

	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, 0, fmt.Errorf("%w: truncated journal payload", ErrCorrupt)
		}

		return nil, 0, fmt.Errorf("read journal payload: %w", err)
	}

	if crc32.Checksum(payload, crcTable) != wantCRC {
		return nil, 0, fmt.Errorf("%w: journal CRC mismatch", ErrCorrupt)
	}

	return payload, int64(journalHeaderSize) + int64(payloadLen), nil
}

// applyJournalPayload decodes one verified journal payload and applies it
// to mem (when mem is non-nil).
func applyJournalPayload(payload []byte, mem *memJournal) error {

	op := journalOp(payload[0])
	key, rest, err := readLenString(payload[1:], maxKeyLen)
	if err != nil {
		return fmt.Errorf("%w: journal key: %w", ErrCorrupt, err)
	}

	kp, err := splitKey(key)
	if err != nil {
		return err
	}

	switch op {
	case opPut:
		return applyJournalPut(kp, rest, mem)
	case opDelete, opDeleteSubtree:
		return applyJournalDelete(op, kp, rest, mem)
	default:
		return fmt.Errorf("%w: unknown journal op %d", ErrCorrupt, op)
	}
}

// applyJournalPut decodes a put payload and records it in mem if non-nil.
func applyJournalPut(kp keyPair, rest []byte, mem *memJournal) error {

	valBytes, tail, err := readLenString(rest, maxJournalPayload)
	if err != nil || len(tail) != 0 {
		return fmt.Errorf("%w: journal put value", ErrCorrupt)
	}

	rec, err := decodeRecord([]byte(valBytes))
	if err != nil {
		return err
	}

	if mem != nil {
		mem.put(kp.dir, kp.name, &rec)
	}

	return nil
}

// applyJournalDelete validates a delete or subtree-delete payload and
// applies it to mem if non-nil.
func applyJournalDelete(op journalOp, kp keyPair, rest []byte, mem *memJournal) error {

	if len(rest) != 0 {
		return fmt.Errorf("%w: trailing bytes in journal delete", ErrCorrupt)
	}

	if mem == nil {
		return nil
	}

	if op == opDeleteSubtree {
		mem.deleteSubtree(kp.dir, kp.name)
	} else {
		mem.delete(kp.dir, kp.name)
	}

	return nil
}

// loop is the single background writer goroutine that writes queued frames
// and fsyncs every 200 records, every 250 ms, or on explicit flush/stop.
func (j *journalLog) loop() {

	defer close(j.done)

	ticker := time.NewTicker(journalSyncInterval)
	defer ticker.Stop()

	unsynced := 0

	for {
		select {
		case req := <-j.reqCh:
			if j.handleReq(req, &unsynced) {
				return
			}
		case <-ticker.C:
			if unsynced > 0 {
				j.recordErr(j.syncLocked())
				unsynced = 0
			}
		}
	}
}

// handleReq processes one journalReq and returns true when the loop should
// exit.
func (j *journalLog) handleReq(req journalReq, unsynced *int) bool {

	if len(req.frame) > 0 && j.err() == nil {
		if _, err := j.buf.Write(req.frame); err != nil {
			j.recordErr(fmt.Errorf("write journal: %w", err))
		} else {
			*unsynced++
		}
	}

	if req.stop {
		err := j.syncLocked()
		j.recordErr(err)
		*unsynced = 0

		if req.sync != nil {
			req.sync <- j.err()
		}

		return true
	}

	if req.sync != nil {
		j.recordErr(j.syncLocked())
		*unsynced = 0
		req.sync <- j.err()

		return false
	}

	if *unsynced >= journalSyncRecords {
		j.recordErr(j.syncLocked())
		*unsynced = 0
	}

	return false
}

// syncLocked flushes the bufio buffer and fsyncs the journal file.
func (j *journalLog) syncLocked() error {

	if err := j.err(); err != nil {
		return err
	}

	if err := j.buf.Flush(); err != nil {
		return fmt.Errorf("flush journal: %w", err)
	}

	if err := j.file.Sync(); err != nil {
		return fmt.Errorf("sync journal: %w", err)
	}

	return nil
}

// recordErr stores the first background I/O error.
func (j *journalLog) recordErr(err error) {

	if err == nil {
		return
	}

	j.errMu.Lock()
	if j.stickyErr == nil {
		j.stickyErr = err
	}

	j.errMu.Unlock()
}

// err returns any sticky background I/O error.
func (j *journalLog) err() error {

	j.errMu.Lock()
	defer j.errMu.Unlock()

	return j.stickyErr
}

// append queues a framed journal mutation for asynchronous writing.
func (j *journalLog) append(frame []byte) error {

	if err := j.err(); err != nil {
		return err
	}

	j.reqCh <- journalReq{frame: frame}

	return nil
}

// flush waits until all queued frames are written and fsynced to disk.
func (j *journalLog) flush() error {

	reply := make(chan error, 1)
	j.reqCh <- journalReq{sync: reply}

	return <-reply
}

// close flushes, fsyncs, stops the writer goroutine and closes the file.
func (j *journalLog) close() error {

	reply := make(chan error, 1)
	j.reqCh <- journalReq{stop: true, sync: reply}
	flushErr := <-reply
	<-j.done

	closeErr := j.file.Close()
	if closeErr != nil {
		closeErr = fmt.Errorf("close journal: %w", closeErr)
	}

	return errors.Join(flushErr, closeErr)
}

// resetAfterCompact stops the writer, truncates and fsyncs the journal to
// zero bytes, and restarts the writer goroutine.
func (j *journalLog) resetAfterCompact() (*journalLog, error) {

	if err := j.close(); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, filePerm)
	if err != nil {
		return nil, fmt.Errorf("truncate journal: %w", err)
	}

	if err := f.Sync(); err != nil {
		return nil, errors.Join(fmt.Errorf("sync truncated journal: %w", err), f.Close())
	}

	next := &journalLog{
		path:  j.path,
		file:  f,
		buf:   bufio.NewWriterSize(f, journalBufSize),
		reqCh: make(chan journalReq, journalQueueDepth),
		done:  make(chan struct{}),
	}

	go next.loop()

	return next, nil
}
