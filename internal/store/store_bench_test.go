package store

import (
	"fmt"
	"path/filepath"
	"testing"
)

// BenchmarkGet measures point lookup throughput over a working set that
// fits in the 64-block LRU cache (target: > 100,000 lookups/sec).
func BenchmarkGet(b *testing.B) {

	const (
		totalDirs   = 50
		filesPerDir = 1000
	)

	dir := b.TempDir()
	buildBenchTable(b, filepath.Join(dir, tableFileName), totalDirs, filesPerDir)

	s, err := Open(dir)
	if err != nil {
		b.Fatalf("Open: %v", err)
	}

	defer func() {
		if closeErr := s.Close(); closeErr != nil {
			b.Errorf("Close: %v", closeErr)
		}
	}()

	keys := make([][2]string, 4096)
	for i := range keys {
		keys[i] = [2]string{
			fmt.Sprintf("d%04d", (i*7)%totalDirs),
			fmt.Sprintf("f%04d", (i*13)%filesPerDir),
		}
	}

	// Warm the 64-block LRU cache.
	for d := range totalDirs {
		if _, getErr := s.Get(fmt.Sprintf("d%04d", d), "f0000"); getErr != nil {
			b.Fatalf("warm Get: %v", getErr)
		}
	}

	b.ResetTimer()

	for i := range b.N {
		k := keys[i&(len(keys)-1)]
		if _, getErr := s.Get(k[0], k[1]); getErr != nil {
			b.Fatalf("Get(%q, %q): %v", k[0], k[1], getErr)
		}
	}
}

// BenchmarkScan10000 measures scanning a single 10,000-entry directory
// (target: under 20 ms/op).
func BenchmarkScan10000(b *testing.B) {

	const entriesPerDir = 10_000

	dir := b.TempDir()
	buildBenchTable(b, filepath.Join(dir, tableFileName), 3, entriesPerDir)

	s, err := Open(dir)
	if err != nil {
		b.Fatalf("Open: %v", err)
	}

	defer func() {
		if closeErr := s.Close(); closeErr != nil {
			b.Errorf("Close: %v", closeErr)
		}
	}()

	b.ResetTimer()

	for range b.N {
		count := 0
		for _, scanErr := range s.Scan("d0001") {
			if scanErr != nil {
				b.Fatalf("Scan: %v", scanErr)
			}

			count++
		}

		if count != entriesPerDir {
			b.Fatalf("Scan count = %d, want %d", count, entriesPerDir)
		}
	}
}

// buildBenchTable streams totalDirs*filesPerDir sorted records directly into
// tblPath for benchmarks.
func buildBenchTable(b *testing.B, tblPath string, totalDirs, filesPerDir int) {

	b.Helper()

	tb, err := newTableBuild(tblPath)
	if err != nil {
		b.Fatalf("newTableBuild: %v", err)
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
		b.Fatalf("encodeRecord: %v", err)
	}

	for d := range totalDirs {
		prefix := fmt.Sprintf("d%04d\x00f", d)
		for f := range filesPerDir {
			if addErr := tb.add(fmt.Sprintf("%s%04d", prefix, f), val); addErr != nil {
				b.Fatalf("tb.add: %v", addErr)
			}
		}
	}

	if finishErr := tb.finish(); finishErr != nil {
		b.Fatalf("tb.finish: %v", finishErr)
	}
}
