// Package walk scans local Linux directories one directory at a time on a
// single filesystem without holding the full directory tree in memory.
//
// Each [Scanner.ScanDir] call reads one directory via [os.ReadDir] and Lstat
// (never following symlinks), applies exclude patterns and [filter.Classify],
// and partitions the entries into accepted folders, accepted files, excluded
// items, and skipped items with typed [filter.SkipReason] values.
package walk
