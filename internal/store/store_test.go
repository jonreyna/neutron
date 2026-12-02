package store

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// modelStore is an in-memory reference model of [Store] used to check
// randomized sequences of Put, Delete, DeleteSubtree, MoveSubtree, Compact,
// Flush and Reopen.
type modelStore struct {
	// entries maps "dir\x00name" to Record.
	entries map[string]Record
}

// testPRNG is a deterministic splitmix64 generator for model tests (avoids
// importing math/rand, which depguard forbids).
type testPRNG struct {
	// state is the 64-bit splitmix state.
	state uint64
}

// newModelStore returns an empty reference model.
func newModelStore() *modelStore {
	return &modelStore{entries: make(map[string]Record)}
}

// put inserts or replaces (dir, name) in the model.
func (m *modelStore) put(dir, name string, rec *Record) {
	m.entries[dir+keySep+name] = *rec
}

// delete removes (dir, name) from the model.
func (m *modelStore) delete(dir, name string) {
	delete(m.entries, dir+keySep+name)
}

// deleteSubtree removes (dir, name) and all descendants under
// joinRel(dir, name).
func (m *modelStore) deleteSubtree(dir, name string) {

	delete(m.entries, dir+keySep+name)
	sub := joinRel(dir, name)

	for k := range m.entries {
		d := keyDir(k)
		if inSubtree(d, sub) {
			delete(m.entries, k)
		}
	}
}

// moveSubtree mirrors Store.MoveSubtree on the in-memory model.
func (m *modelStore) moveSubtree(oldDir, oldName, newDir, newName string) bool {

	oldKey := oldDir + keySep + oldName
	rootRec, ok := m.entries[oldKey]
	if !ok {
		return false
	}

	oldSub := joinRel(oldDir, oldName)
	newSub := joinRel(newDir, newName)
	if oldSub == newSub {
		return true
	}

	var moved []Entry
	for k, rec := range m.entries {
		d, n, _ := strings.Cut(k, keySep)
		if inSubtree(d, oldSub) {
			moved = append(moved, Entry{Dir: d, Name: n, Record: rec})
		}
	}

	m.deleteSubtree(oldDir, oldName)
	m.deleteSubtree(newDir, newName)
	m.put(newDir, newName, &rootRec)

	for i := range moved {
		e := &moved[i]
		newD := newSub + strings.TrimPrefix(e.Dir, oldSub)
		m.put(newD, e.Name, &e.Record)
	}

	return true
}

// scan returns sorted direct children of dir from the model.
func (m *modelStore) scan(dir string) []Entry {

	var out []Entry
	for k, rec := range m.entries {
		d, n, _ := strings.Cut(k, keySep)
		if d == dir {
			out = append(out, Entry{Dir: d, Name: n, Record: rec})
		}
	}

	slices.SortFunc(out, func(a, b Entry) int {
		return strings.Compare(a.Name, b.Name)
	})

	return out
}

// newTestPRNG creates a deterministic testPRNG seeded with seed.
func newTestPRNG(seed uint64) *testPRNG {
	return &testPRNG{state: seed}
}

// next returns the next pseudo-random uint64.
func (p *testPRNG) next() uint64 {

	p.state += 0x9e3779b97f4a7c15
	z := p.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb

	return z ^ (z >> 31)
}

// intn returns a pseudo-random int in [0, n).
func (p *testPRNG) intn(n int) int {
	return int(p.next() % uint64(n)) //nolint:gosec // G115: n is small positive test slice length
}

// TestStoreBasicAndMetadata checks Get, Put, Scan, Delete, DeleteSubtree,
// MoveSubtree, sibling-prefix isolation (a/b vs a/b-old), Meta, Writers,
// Dirty, Check, Stats and Closed errors.
func TestStoreBasicAndMetadata(t *testing.T) {

	t.Parallel()

	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	w1, err := s.RegisterWriter(WriterInfo{Tool: "neutron@0.1.0+abc", Model: "pgp-v1", Format: 1})
	if err != nil || w1 != 1 {
		t.Fatalf("RegisterWriter 1 = (%d, %v), want (1, nil)", w1, err)
	}

	w1Again, err := s.RegisterWriter(WriterInfo{Tool: "neutron@0.1.0+abc", Model: "pgp-v1", Format: 1})
	if err != nil || w1Again != 1 {
		t.Fatalf("RegisterWriter duplicate = (%d, %v), want (1, nil)", w1Again, err)
	}

	wExt, err := s.RegisterWriter(WriterInfo{External: true})
	if err != nil || wExt != 2 {
		t.Fatalf("RegisterWriter external = (%d, %v), want (2, nil)", wExt, err)
	}

	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	wantMeta := Meta{
		SchemaVersion: SchemaVersion,
		VolumeID:      "vol-1",
		DestRootID:    "root-1",
		EventCursor:   "cur-42",
		LastRun:       now,
	}

	if setErr := s.SetMeta(&wantMeta); setErr != nil {
		t.Fatalf("SetMeta: %v", setErr)
	}

	if dirtyErr := s.AddDirty("node-b", "node-a", "node-b"); dirtyErr != nil {
		t.Fatalf("AddDirty: %v", dirtyErr)
	}

	if !s.IsDirty("node-a") || s.IsDirty("node-c") {
		t.Fatal("IsDirty mismatch")
	}

	if got := s.Dirty(); !slices.Equal(got, []string{"node-a", "node-b"}) {
		t.Fatalf("Dirty = %v, want [node-a node-b]", got)
	}

	if clearErr := s.ClearDirty("node-a"); clearErr != nil {
		t.Fatalf("ClearDirty: %v", clearErr)
	}

	// Verify sibling directory prefix safety: deleting "a/b" must NOT
	// touch "a/b-old" (whose '-' byte 0x2D sorts between '\x00' and '/').
	recDir := Record{Kind: KindDir, NodeID: "d1", Status: StatusSynced, WriterID: w1}
	recFile := Record{
		Kind:      KindFile,
		Size:      1234,
		MtimeSec:  1796156198,
		MtimeNsec: 555_000_000,
		HasSHA1:   true,
		SHA1:      [20]byte{1, 2, 3, 4, 5},
		NodeID:    "f1",
		Status:    StatusSynced,
		Detail:    "ok",
		WriterID:  w1,
	}

	for _, op := range []struct {
		d, n string
		r    Record
	}{
		{"a", "b", recDir},
		{"a/b", "inside.txt", recFile},
		{"a/b/deep", "leaf.txt", recFile},
		{"a", "b-old", recDir},
		{"a/b-old", "keep.txt", recFile},
	} {
		rec := op.r
		if putErr := s.Put(op.d, op.n, &rec); putErr != nil {
			t.Fatalf("Put(%q, %q): %v", op.d, op.n, putErr)
		}
	}

	if compactErr := s.Compact(); compactErr != nil {
		t.Fatalf("Compact: %v", compactErr)
	}

	if delErr := s.DeleteSubtree("a", "b"); delErr != nil {
		t.Fatalf("DeleteSubtree: %v", delErr)
	}

	if _, getErr := s.Get("a/b", "inside.txt"); !errors.Is(getErr, ErrNotFound) {
		t.Fatalf("Get deleted inside.txt = %v, want ErrNotFound", getErr)
	}

	if _, getErr := s.Get("a/b/deep", "leaf.txt"); !errors.Is(getErr, ErrNotFound) {
		t.Fatalf("Get deleted leaf.txt = %v, want ErrNotFound", getErr)
	}

	gotKeep, err := s.Get("a/b-old", "keep.txt")
	if err != nil || gotKeep != recFile {
		t.Fatalf("Get(a/b-old/keep.txt) = (%+v, %v), want %+v", gotKeep, err, recFile)
	}

	newFile := recFile
	newFile.NodeID = "f-new"
	if putErr := s.Put("a/b", "reborn.txt", &newFile); putErr != nil {
		t.Fatalf("Put reborn: %v", putErr)
	}

	if moveErr := s.MoveSubtree("a", "b-old", "moved", "target"); moveErr != nil {
		t.Fatalf("MoveSubtree: %v", moveErr)
	}

	if _, getErr := s.Get("a/b-old", "keep.txt"); !errors.Is(getErr, ErrNotFound) {
		t.Fatalf("Get old moved path = %v, want ErrNotFound", getErr)
	}

	if gotMoved, getErr := s.Get("moved/target", "keep.txt"); getErr != nil || gotMoved != recFile {
		t.Fatalf("Get moved/target/keep.txt = (%+v, %v)", gotMoved, getErr)
	}

	if checkErr := s.Check(); checkErr != nil {
		t.Fatalf("Check before close: %v", checkErr)
	}

	if closeErr := s.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}

	if _, getErr := s.Get("a/b", "reborn.txt"); !errors.Is(getErr, ErrClosed) {
		t.Fatalf("Get after Close = %v, want ErrClosed", getErr)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := s2.Close(); closeErr != nil {
			t.Errorf("Close s2: %v", closeErr)
		}
	})

	if s2.Meta() != wantMeta {
		t.Fatalf("Meta = %+v, want %+v", s2.Meta(), wantMeta)
	}

	if len(s2.Writers()) != 2 {
		t.Fatalf("Writers = %+v, want 2", s2.Writers())
	}

	if got := s2.Dirty(); !slices.Equal(got, []string{"node-b"}) {
		t.Fatalf("Dirty after reopen = %v, want [node-b]", got)
	}

	if got, getErr := s2.Get("a/b", "reborn.txt"); getErr != nil || got != newFile {
		t.Fatalf("reborn.txt after reopen = (%+v, %v)", got, getErr)
	}

	if got, getErr := s2.Get("moved/target", "keep.txt"); getErr != nil || got != recFile {
		t.Fatalf("moved/target/keep.txt after reopen = (%+v, %v)", got, getErr)
	}

	if compactErr := s2.Compact(); compactErr != nil {
		t.Fatalf("Compact after reopen: %v", compactErr)
	}

	if checkErr := s2.Check(); checkErr != nil {
		t.Fatalf("Check after compact: %v", checkErr)
	}

	st := s2.Stats()
	if st.TableRecords != 3 || st.JournalRecords != 0 || st.DirtyNodes != 1 || st.Writers != 2 {
		t.Fatalf("unexpected Stats: %+v", st)
	}

	if resetErr := s2.ResetDirty(); resetErr != nil {
		t.Fatalf("ResetDirty: %v", resetErr)
	}

	if len(s2.Dirty()) != 0 {
		t.Fatalf("Dirty not empty after ResetDirty: %v", s2.Dirty())
	}
}

// TestValidationErrors checks invalid keys, records, MoveSubtree-into-self
// and invalid metadata inputs.
func TestValidationErrors(t *testing.T) {

	t.Parallel()

	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("Close: %v", closeErr)
		}
	})

	validRec := Record{Kind: KindFile, Status: StatusSynced, NodeID: "n1"}

	badKeys := []struct {
		name string
		dir  string
		file string
	}{
		{"empty name", "", ""},
		{"slash in name", "", "a/b"},
		{"nul in name", "", "a\x00b"},
		{"dot name", "", "."},
		{"dotdot name", "", ".."},
		{"leading slash dir", "/a", "f"},
		{"trailing slash dir", "a/", "f"},
		{"empty segment dir", "a//b", "f"},
		{"dot segment dir", "a/./b", "f"},
		{"dotdot segment dir", "a/../b", "f"},
		{"nul in dir", "a\x00b", "f"},
	}

	for _, tc := range badKeys {
		t.Run("key/"+tc.name, func(t *testing.T) {

			t.Parallel()

			if putErr := s.Put(tc.dir, tc.file, &validRec); !errors.Is(putErr, ErrMalformed) {
				t.Fatalf("Put(%q, %q) = %v, want ErrMalformed", tc.dir, tc.file, putErr)
			}

			if _, getErr := s.Get(tc.dir, tc.file); !errors.Is(getErr, ErrMalformed) {
				t.Fatalf("Get(%q, %q) = %v, want ErrMalformed", tc.dir, tc.file, getErr)
			}
		})
	}

	badRecs := []struct {
		name string
		rec  Record
	}{
		{"bad kind", Record{Kind: 99, Status: StatusSynced}},
		{"bad status", Record{Kind: KindFile, Status: 99}},
		{"negative size", Record{Kind: KindFile, Status: StatusSynced, Size: -1}},
		{"bad nsec", Record{Kind: KindFile, Status: StatusSynced, MtimeNsec: 1_000_000_000}},
	}

	for _, tc := range badRecs {
		t.Run("record/"+tc.name, func(t *testing.T) {

			t.Parallel()

			rec := tc.rec
			if putErr := s.Put("", "f", &rec); !errors.Is(putErr, ErrMalformed) {
				t.Fatalf("Put = %v, want ErrMalformed", putErr)
			}
		})
	}

	dirRec := Record{Kind: KindDir, Status: StatusSynced, NodeID: "d1"}
	if putErr := s.Put("a", "b", &dirRec); putErr != nil {
		t.Fatalf("Put a/b: %v", putErr)
	}

	if moveErr := s.MoveSubtree("a", "b", "a/b/sub", "c"); !errors.Is(moveErr, ErrMalformed) {
		t.Fatalf("MoveSubtree into own subtree = %v, want ErrMalformed", moveErr)
	}

	if moveErr := s.MoveSubtree("missing", "x", "dst", "y"); !errors.Is(moveErr, ErrNotFound) {
		t.Fatalf("MoveSubtree missing = %v, want ErrNotFound", moveErr)
	}

	if dirtyErr := s.AddDirty("bad\nid"); !errors.Is(dirtyErr, ErrMalformed) {
		t.Fatalf("AddDirty newline = %v, want ErrMalformed", dirtyErr)
	}

	if _, wErr := s.RegisterWriter(WriterInfo{}); !errors.Is(wErr, ErrMalformed) {
		t.Fatalf("RegisterWriter empty = %v, want ErrMalformed", wErr)
	}
}

// TestRandomizedAgainstModel executes randomized sequences of Put, Delete,
// DeleteSubtree, MoveSubtree, Compact, Flush and Reopen across multiple
// seeds and compares every Get, Scan and All result with modelStore.
func TestRandomizedAgainstModel(t *testing.T) {

	t.Parallel()

	seeds := []struct {
		name   string
		seed   uint64
		steps  int
		maxOps int
	}{
		{"small frequent auto-compact", 1, 400, 40},
		{"medium mixed ops", 2, 500, 120},
		{"large journal before compact", 3, 500, 10_000},
	}

	for _, tc := range seeds {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			dir := t.TempDir()
			s, err := Open(dir)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}

			s.maxJournalOps = tc.maxOps
			model := newModelStore()
			rng := newTestPRNG(tc.seed)

			dirs := []string{"", "a", "a/b", "a/b-old", "a/b/c", "x", "x/y"}
			names := []string{"f0", "f1", "f2", "f3", "b", "b-old", "c", "y"}

			for step := range tc.steps {
				op := rng.intn(100)
				d := dirs[rng.intn(len(dirs))]
				n := names[rng.intn(len(names))]

				switch {
				case op < 45:
					rec := randomRecord(rng, step)
					if putErr := s.Put(d, n, &rec); putErr != nil {
						t.Fatalf("step %d Put(%q,%q): %v", step, d, n, putErr)
					}

					model.put(d, n, &rec)
				case op < 65:
					if delErr := s.Delete(d, n); delErr != nil {
						t.Fatalf("step %d Delete(%q,%q): %v", step, d, n, delErr)
					}

					model.delete(d, n)
				case op < 75:
					if delErr := s.DeleteSubtree(d, n); delErr != nil {
						t.Fatalf("step %d DeleteSubtree(%q,%q): %v", step, d, n, delErr)
					}

					model.deleteSubtree(d, n)
				case op < 85:
					nd := dirs[rng.intn(len(dirs))]
					nn := names[rng.intn(len(names))]
					oldSub := joinRel(d, n)
					newSub := joinRel(nd, nn)

					if oldSub != newSub && inSubtree(newSub, oldSub) {
						continue
					}

					moveErr := s.MoveSubtree(d, n, nd, nn)
					moved := model.moveSubtree(d, n, nd, nn)
					if moved && moveErr != nil {
						t.Fatalf("step %d MoveSubtree(%q,%q -> %q,%q): %v", step, d, n, nd, nn, moveErr)
					}

					if !moved && !errors.Is(moveErr, ErrNotFound) {
						t.Fatalf("step %d MoveSubtree missing = %v, want ErrNotFound", step, moveErr)
					}
				case op < 92:
					if compactErr := s.Compact(); compactErr != nil {
						t.Fatalf("step %d Compact: %v", step, compactErr)
					}
				default:
					if closeErr := s.Close(); closeErr != nil {
						t.Fatalf("step %d Close: %v", step, closeErr)
					}

					s, err = Open(dir)
					if err != nil {
						t.Fatalf("step %d Reopen: %v", step, err)
					}

					s.maxJournalOps = tc.maxOps
				}

				if step%25 == 0 {
					verifyAgainstModel(t, s, model, dirs)
				}
			}

			verifyAgainstModel(t, s, model, dirs)

			if checkErr := s.Check(); checkErr != nil {
				t.Fatalf("final Check: %v", checkErr)
			}

			if closeErr := s.Close(); closeErr != nil {
				t.Fatalf("final Close: %v", closeErr)
			}
		})
	}
}

// verifyAgainstModel checks every Get, Scan and All result of s against m.
func verifyAgainstModel(t *testing.T, s *Store, m *modelStore, dirs []string) {

	t.Helper()

	for _, d := range dirs {
		want := m.scan(d)
		var got []Entry

		for e, err := range s.Scan(d) {
			if err != nil {
				t.Fatalf("Scan(%q): %v", d, err)
			}

			got = append(got, e)
		}

		if !slices.Equal(got, want) {
			t.Fatalf("Scan(%q) got %d entries, want %d", d, len(got), len(want))
		}
	}

	allCount := 0
	for e, err := range s.All() {
		if err != nil {
			t.Fatalf("All: %v", err)
		}

		want, ok := m.entries[e.Dir+keySep+e.Name]
		if !ok || want != e.Record {
			t.Fatalf("All entry (%q, %q) = %+v, want (%+v, %v)", e.Dir, e.Name, e.Record, want, ok)
		}

		got, getErr := s.Get(e.Dir, e.Name)
		if getErr != nil || got != want {
			t.Fatalf("Get(%q, %q) = (%+v, %v), want %+v", e.Dir, e.Name, got, getErr, want)
		}

		allCount++
	}

	if allCount != len(m.entries) {
		t.Fatalf("All yielded %d entries, model has %d", allCount, len(m.entries))
	}
}

// TestCrashRecovery simulates killing the writer at random byte offsets
// inside the journal, flipping tail CRC bits, and leaving an interrupted
// table.tmp behind, verifying consistent recovery on reopen.
func TestCrashRecovery(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name string
		mode string
	}{
		{"truncated journal mid-header", "trunc_header"},
		{"truncated journal header-only", "header_only"},
		{"truncated journal mid-payload", "trunc_payload"},
		{"corrupt journal tail CRC", "corrupt_crc"},
		{"interrupted compaction leftover table.tmp", "interrupted_compact"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			dir := t.TempDir()
			s, err := Open(dir)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}

			for i := range 20 {
				rec := Record{Kind: KindFile, Size: int64(i), NodeID: fmt.Sprintf("t-%d", i), Status: StatusSynced}
				if putErr := s.Put("base", fmt.Sprintf("f%02d", i), &rec); putErr != nil {
					t.Fatalf("Put base: %v", putErr)
				}
			}

			if compactErr := s.Compact(); compactErr != nil {
				t.Fatalf("Compact: %v", compactErr)
			}

			for i := range 10 {
				rec := Record{Kind: KindFile, Size: int64(100 + i), NodeID: fmt.Sprintf("j-%d", i), Status: StatusSynced}
				if putErr := s.Put("journal", fmt.Sprintf("j%02d", i), &rec); putErr != nil {
					t.Fatalf("Put journal: %v", putErr)
				}
			}

			if closeErr := s.Close(); closeErr != nil {
				t.Fatalf("Close: %v", closeErr)
			}

			jPath := filepath.Join(dir, journalFileName)
			jData, err := os.ReadFile(jPath)
			if err != nil {
				t.Fatalf("ReadFile journal: %v", err)
			}

			switch tc.mode {
			case "trunc_header":
				if wErr := os.WriteFile(jPath, append(jData, 0x10, 0x00, 0x00), filePerm); wErr != nil {
					t.Fatal(wErr)
				}
			case "header_only":
				// A full 8-byte header with zero payload bytes must be
				// rejected as corrupt and truncated back to the last frame.
				loneHdr := []byte{0x10, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}
				if wErr := os.WriteFile(jPath, append(jData, loneHdr...), filePerm); wErr != nil {
					t.Fatal(wErr)
				}
			case "trunc_payload":
				if wErr := os.WriteFile(jPath, jData[:len(jData)-5], filePerm); wErr != nil {
					t.Fatal(wErr)
				}
			case "corrupt_crc":
				jData[len(jData)-1] ^= 0xff
				if wErr := os.WriteFile(jPath, jData, filePerm); wErr != nil {
					t.Fatal(wErr)
				}
			case "interrupted_compact":
				tmpPath := filepath.Join(dir, tableTmpName)
				if wErr := os.WriteFile(tmpPath, []byte("partial compaction bytes"), filePerm); wErr != nil {
					t.Fatal(wErr)
				}
			default:
				t.Fatalf("unknown crash mode %q", tc.mode)
			}

			reopened, err := Open(dir)
			if err != nil {
				t.Fatalf("Reopen after %s: %v", tc.mode, err)
			}

			t.Cleanup(func() {
				if closeErr := reopened.Close(); closeErr != nil {
					t.Errorf("Close reopened: %v", closeErr)
				}
			})

			for i := range 20 {
				if _, getErr := reopened.Get("base", fmt.Sprintf("f%02d", i)); getErr != nil {
					t.Fatalf("missing base f%02d: %v", i, getErr)
				}
			}

			wantJournal := 9
			if tc.mode == "trunc_header" || tc.mode == "header_only" || tc.mode == "interrupted_compact" {
				wantJournal = 10
			}

			for i := range wantJournal {
				if _, getErr := reopened.Get("journal", fmt.Sprintf("j%02d", i)); getErr != nil {
					t.Fatalf("missing journal j%02d: %v", i, getErr)
				}
			}

			if checkErr := reopened.Check(); checkErr != nil {
				t.Fatalf("Check after recovery: %v", checkErr)
			}

			afterRec := Record{Kind: KindFile, Status: StatusSynced, NodeID: "ok"}
			if putErr := reopened.Put("after", "ok.txt", &afterRec); putErr != nil {
				t.Fatalf("Put after recovery: %v", putErr)
			}

			if checkErr := reopened.Check(); checkErr != nil {
				t.Fatalf("Check after new write: %v", checkErr)
			}
		})
	}
}

// TestCheckDetectsCorruption verifies that Check and Open catch flipped
// bytes in table data blocks, table footer and journal frames.
func TestCheckDetectsCorruption(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name      string
		corrupt   func(t *testing.T, dir string)
		checkOpen bool
	}{
		{
			name: "flipped table block byte",
			corrupt: func(t *testing.T, dir string) {
				t.Helper()
				flipByteInFile(t, filepath.Join(dir, tableFileName), 0)
			},
		},
		{
			name: "flipped table footer byte",
			corrupt: func(t *testing.T, dir string) {
				t.Helper()
				p := filepath.Join(dir, tableFileName)
				info, err := os.Stat(p)
				if err != nil {
					t.Fatal(err)
				}

				flipByteInFile(t, p, info.Size()-1)
			},
			checkOpen: true,
		},
		{
			name: "flipped journal byte",
			corrupt: func(t *testing.T, dir string) {
				t.Helper()
				flipByteInFile(t, filepath.Join(dir, journalFileName), 10)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			dir := t.TempDir()
			s, err := Open(dir)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}

			recA := Record{Kind: KindFile, Status: StatusSynced, NodeID: "n1"}
			if putErr := s.Put("d", "a", &recA); putErr != nil {
				t.Fatal(putErr)
			}

			if compactErr := s.Compact(); compactErr != nil {
				t.Fatal(compactErr)
			}

			recB := Record{Kind: KindFile, Status: StatusSynced, NodeID: "n2"}
			if putErr := s.Put("d", "b", &recB); putErr != nil {
				t.Fatal(putErr)
			}

			if flushErr := s.Flush(); flushErr != nil {
				t.Fatal(flushErr)
			}

			tc.corrupt(t, dir)

			if tc.checkOpen {
				if closeErr := s.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}

				if _, openErr := Open(dir); !errors.Is(openErr, ErrCorrupt) {
					t.Fatalf("Open with corrupt footer = %v, want ErrCorrupt", openErr)
				}

				return
			}

			if checkErr := s.Check(); !errors.Is(checkErr, ErrCorrupt) {
				t.Fatalf("Check = %v, want ErrCorrupt", checkErr)
			}

			if closeErr := s.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
		})
	}
}

// TestConcurrentAccess stresses concurrent Put, Get, Scan, All and Compact
// under the race detector.
func TestConcurrentAccess(t *testing.T) {

	t.Parallel()

	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("Close: %v", closeErr)
		}
	})

	var wg sync.WaitGroup

	for worker := range 8 {
		wg.Go(func() {
			dir := fmt.Sprintf("w%d", worker)
			for i := range 80 {
				name := fmt.Sprintf("f%03d", i)
				rec := Record{Kind: KindFile, Size: int64(i), NodeID: name, Status: StatusSynced}
				if putErr := s.Put(dir, name, &rec); putErr != nil {
					t.Errorf("Put: %v", putErr)

					return
				}

				if i%10 == 0 {
					if _, getErr := s.Get(dir, name); getErr != nil {
						t.Errorf("Get: %v", getErr)

						return
					}
				}
			}
		})
	}

	wg.Go(func() {
		for range 5 {
			if compactErr := s.Compact(); compactErr != nil {
				t.Errorf("Compact: %v", compactErr)

				return
			}

			for _, scanErr := range s.Scan("w0") {
				if scanErr != nil {
					t.Errorf("Scan: %v", scanErr)

					return
				}
			}
		}
	})

	wg.Wait()

	if checkErr := s.Check(); checkErr != nil {
		t.Fatalf("Check: %v", checkErr)
	}
}

// TestTwoMillionRecordsHeap builds a 2,000,000-record table on disk, opens
// it, runs lookups across more blocks than the LRU holds, and verifies heap
// allocation stays well under the 64 MiB ceiling from the plan.
//
//nolint:paralleltest // measures retained HeapAlloc without concurrent test noise
func TestTwoMillionRecordsHeap(t *testing.T) {

	if testing.Short() {
		t.Skip("skipping 2M record heap test in -short mode")
	}

	const (
		totalDirs    = 2000
		filesPerDir  = 1000
		totalRecords = totalDirs * filesPerDir
		maxHeapBytes = 64 << 20
	)

	dir := t.TempDir()
	tblPath := filepath.Join(dir, tableFileName)

	buildTwoMillionTable(t, tblPath, totalDirs, filesPerDir)

	runtime.GC() //nolint:revive // call-to-gc: establish baseline HeapAlloc before opening the 2M table
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open 2M table: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("Close: %v", closeErr)
		}
	})

	st := s.Stats()
	if st.TableRecords != totalRecords {
		t.Fatalf("TableRecords = %d, want %d", st.TableRecords, totalRecords)
	}

	for i := range 200 {
		d := fmt.Sprintf("d%04d", (i*97)%totalDirs)
		n := fmt.Sprintf("f%04d", (i*31)%filesPerDir)
		if _, getErr := s.Get(d, n); getErr != nil {
			t.Fatalf("Get(%q, %q): %v", d, n, getErr)
		}
	}

	runtime.GC() //nolint:revive // call-to-gc: measure retained HeapAlloc after 2M table lookups
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	var delta uint64
	if after.HeapAlloc > before.HeapAlloc {
		delta = after.HeapAlloc - before.HeapAlloc
	}

	t.Logf("2M records: %d blocks, %.1f MiB on disk, heap delta %.2f MiB (total heap %.2f MiB)",
		st.TableBlocks, float64(st.TableBytes)/(1<<20), float64(delta)/(1<<20), float64(after.HeapAlloc)/(1<<20))

	if delta >= maxHeapBytes {
		t.Fatalf("2M record store heap delta = %d bytes, want < %d", delta, maxHeapBytes)
	}
}

// buildTwoMillionTable streams totalDirs*filesPerDir sorted records directly
// into a compacted table file.
func buildTwoMillionTable(t *testing.T, tblPath string, totalDirs, filesPerDir int) {

	t.Helper()

	tb, err := newTableBuild(tblPath)
	if err != nil {
		t.Fatalf("newTableBuild: %v", err)
	}

	rec := Record{
		Kind:      KindFile,
		Size:      4096,
		MtimeSec:  1796156198,
		MtimeNsec: 123_456_789,
		HasSHA1:   true,
		NodeID:    "node-0123456789abcdef",
		Status:    StatusSynced,
		WriterID:  1,
	}

	val, err := encodeRecord(nil, &rec)
	if err != nil {
		t.Fatalf("encodeRecord: %v", err)
	}

	for d := range totalDirs {
		prefix := fmt.Sprintf("d%04d\x00f", d)
		for f := range filesPerDir {
			key := fmt.Sprintf("%s%04d", prefix, f)
			if addErr := tb.add(key, val); addErr != nil {
				t.Fatalf("tb.add: %v", addErr)
			}
		}
	}

	if finishErr := tb.finish(); finishErr != nil {
		t.Fatalf("tb.finish: %v", finishErr)
	}
}

// flipByteInFile XORs a single byte at offset in path.
func flipByteInFile(t *testing.T, path string, offset int64) {

	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	data[offset] ^= 0x01
	if err := os.WriteFile(path, data, filePerm); err != nil {
		t.Fatal(err)
	}
}

// randomRecord builds a deterministic Record for randomized model tests.
func randomRecord(rng *testPRNG, step int) Record {

	kinds := []Kind{KindFile, KindDir}
	statuses := []Status{StatusSynced, StatusSkippedConflict, StatusTrashed, StatusDryRun}

	r := Record{
		Kind:      kinds[rng.intn(len(kinds))],
		Size:      int64(rng.intn(1 << 20)),
		MtimeSec:  1796000000 + int64(step),
		MtimeNsec: int32(rng.intn(1_000_000_000)), //nolint:gosec // G115: bounded by 1e9
		NodeID:    fmt.Sprintf("node-%d", step),
		Status:    statuses[rng.intn(len(statuses))],
		WriterID:  uint32(rng.intn(4)), //nolint:gosec // G115: in [0, 3]
	}

	if r.Kind == KindFile {
		r.HasSHA1 = true
		binary.LittleEndian.PutUint64(r.SHA1[:8], rng.next())
	}

	if rng.intn(4) == 0 {
		r.Detail = fmt.Sprintf("detail-%d", step)
	}

	return r
}

// TestRandomRealBytes sanity-checks using crypto/rand for SHA1s.
func TestRandomRealBytes(t *testing.T) {

	t.Parallel()

	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := s.Close(); closeErr != nil {
			t.Errorf("Close: %v", closeErr)
		}
	})

	var sha [20]byte
	if _, rErr := rand.Read(sha[:]); rErr != nil {
		t.Fatal(rErr)
	}

	rec := Record{Kind: KindFile, Size: 7, HasSHA1: true, SHA1: sha, NodeID: "abc", Status: StatusSynced, WriterID: 1}
	if putErr := s.Put("", "r", &rec); putErr != nil {
		t.Fatal(putErr)
	}

	got, err := s.Get("", "r")
	if err != nil || got != rec {
		t.Fatalf("Get = (%+v, %v), want %+v", got, err, rec)
	}
}
