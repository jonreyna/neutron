// Package filter validates Proton Drive file names, classifies local Linux
// filesystem entries by mode and device ID, and compiles/matches exclude
// patterns.
//
// Name validation follows Proton Drive's cross-client safety rules so
// structural hazards cannot be uploaded as poison nodes. Entry
// classification identifies regular files and directories on the same
// filesystem while flagging symlinks, FIFOs, Unix sockets, devices, mount
// crossings, and invalid names with typed [SkipReason] values.
package filter
