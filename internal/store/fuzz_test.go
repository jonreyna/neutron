package store

import (
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

// FuzzDecodeRecord feeds arbitrary bytes into decodeRecord and checks that
// every accepted record round-trips through encodeRecord.
func FuzzDecodeRecord(f *testing.F) {

	sample := Record{
		Kind:      KindFile,
		Size:      1024,
		MtimeSec:  1796156198,
		MtimeNsec: 500,
		HasSHA1:   true,
		NodeID:    "node-1",
		Status:    StatusSynced,
		Detail:    "ok",
		WriterID:  1,
	}

	if enc, err := encodeRecord(nil, &sample); err == nil {
		f.Add(enc)
	}

	f.Add([]byte{})
	f.Add([]byte{1, 1, 0})

	f.Fuzz(func(t *testing.T, data []byte) {

		rec, err := decodeRecord(data)
		if err != nil {
			return
		}

		reencoded, err := encodeRecord(nil, &rec)
		if err != nil {
			t.Fatalf("encodeRecord after valid decode: %v", err)
		}

		again, err := decodeRecord(reencoded)
		if err != nil {
			t.Fatalf("re-decode: %v", err)
		}

		if again != rec {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", again, rec)
		}
	})
}

// FuzzDecodeBlock feeds arbitrary bytes into decodeBlock to ensure no
// panics or unbounded allocations.
func FuzzDecodeBlock(f *testing.F) {

	f.Add([]byte{})
	f.Add([]byte{3, 'a', 0, 'b', 0})

	f.Fuzz(func(t *testing.T, data []byte) {

		blk, err := decodeBlock(data)
		if err != nil {
			return
		}

		if len(blk.entries) == 0 {
			t.Fatal("accepted empty block")
		}
	})
}

// FuzzJournalReplay feeds arbitrary bytes as a journal file through
// replayJournal in both check and crash-recovery modes.
func FuzzJournalReplay(f *testing.F) {

	crcTable := crc32.MakeTable(crc32.Castagnoli)
	rec := Record{Kind: KindFile, Status: StatusSynced, NodeID: "n1"}

	if frame, err := encodeJournalPut("dir\x00file", &rec, crcTable); err == nil {
		f.Add(frame)
	}

	if frame, err := encodeJournalDelete(opDelete, "dir\x00file", crcTable); err == nil {
		f.Add(frame)
	}

	f.Add([]byte{})
	f.Add([]byte{1, 2, 3, 4})
	f.Add([]byte("000\x000000"))

	f.Fuzz(func(t *testing.T, data []byte) {

		path := filepath.Join(t.TempDir(), "journal")
		if err := os.WriteFile(path, data, filePerm); err != nil {
			t.Fatal(err)
		}

		file, err := os.OpenFile(path, os.O_RDWR, filePerm)
		if err != nil {
			t.Fatal(err)
		}

		defer func() {
			if closeErr := file.Close(); closeErr != nil {
				t.Errorf("Close: %v", closeErr)
			}
		}()

		verifyErr := verifyJournal(file, crcTable)

		mem := newMemJournal()
		goodOffset, err := recoverJournal(file, mem, crcTable)
		if err != nil {
			t.Fatalf("recoverJournal: %v", err)
		}

		if verifyErr == nil && goodOffset != int64(len(data)) {
			t.Fatalf("verifyJournal succeeded but recoverJournal truncated %d to %d", len(data), goodOffset)
		}
	})
}
