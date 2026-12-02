package filter

import (
	"io/fs"
	"syscall"
)

// Classification holds the outcome of classifying a filesystem entry.
type Classification struct {
	// Kind is [KindDir], [KindFile], or [KindSkip].
	Kind EntryKind
	// Reason is [SkipNone] when accepted, or the typed skip reason.
	Reason SkipReason
	// Detail provides human-readable context when Reason is non-zero.
	Detail string
}

// Classify evaluates one non-excluded filesystem entry against mode rules,
// Proton Drive filename safety rules, and single-filesystem device checks.
func Classify(in ClassifyInput) Classification {

	if reason, ok := classifySpecialMode(in.Mode); ok {
		return Classification{
			Kind:   KindSkip,
			Reason: reason,
			Detail: reason.String(),
		}
	}

	if err := CheckName(in.Name); err != nil {
		return Classification{
			Kind:   KindSkip,
			Reason: SkipInvalidName,
			Detail: err.Error(),
		}
	}

	if in.HasDev && in.EntryDev != in.RootDev {
		return Classification{
			Kind:   KindSkip,
			Reason: SkipMountPoint,
			Detail: "crosses filesystem boundary",
		}
	}

	if in.Mode.IsDir() {
		return Classification{Kind: KindDir}
	}

	return Classification{Kind: KindFile}
}

// DeviceID extracts the Linux filesystem device ID (st_dev) from info.
func DeviceID(info fs.FileInfo) (uint64, bool) {

	if info == nil {
		return 0, false
	}

	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}

	return st.Dev, true
}

// classifySpecialMode checks whether mode represents a symlink, FIFO,
// socket, device, or other non-regular, non-directory entry.
func classifySpecialMode(mode fs.FileMode) (SkipReason, bool) {

	switch {
	case mode&fs.ModeSymlink != 0:
		return SkipSymlink, true
	case mode&fs.ModeNamedPipe != 0:
		return SkipNamedPipe, true
	case mode&fs.ModeSocket != 0:
		return SkipSocket, true
	case mode&(fs.ModeDevice|fs.ModeCharDevice) != 0:
		return SkipDevice, true
	case !mode.IsRegular() && !mode.IsDir():
		return SkipSpecial, true
	default:
		return SkipNone, false
	}
}
