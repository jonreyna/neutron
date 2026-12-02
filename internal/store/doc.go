// Package store implements a zero-dependency, log-structured manifest store
// for neutron's synced files and folders, sized for millions of records
// under a fixed memory ceiling.
//
// Each profile's state directory holds five files:
//   - table: a sorted SSTable of 64 KiB blocks with per-block CRC-32C
//     checksums, a block index and a checksummed footer;
//   - journal: an append-only log of CRC-32C framed mutations replayed on
//     open and compacted into table periodically or on [Store.Compact];
//   - meta.json: schema version, Drive volume ID, destination root node,
//     event cursor and last run time;
//   - dirty: sorted remote node IDs marked changed by Drive events;
//   - writers.json: upload provenance records referenced by [Record.WriterID].
//
// Keys are encoded as relative directory + "\x00" + entry name so that a
// directory's direct children are contiguous and ordered by name. [Store]
// is safe for concurrent use.
package store
