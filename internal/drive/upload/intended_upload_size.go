package upload

const (
	// sizePrecision is the step, in bytes, that announced upload sizes are
	// rounded down to, matching ProtonDriveApps/sdk.
	sizePrecision = 100_000
	// tinyFileLimit is the size below which every file announces
	// tinyFileSize, matching ProtonDriveApps/sdk.
	tinyFileLimit = 4096
	// tinyFileSize is the size announced for every file under tinyFileLimit.
	tinyFileSize = tinyFileLimit - 1
)

// reducedSize coarsens size the way ProtonDriveApps/sdk's
// reduceSizePrecision does (client/js/src/telemetry.ts at js/v0.25.0), so a
// draft never announces the exact plaintext size: 0 stays 0, anything under
// 4,096 bytes becomes 4,095, anything under 100,000 becomes 100,000, and
// larger sizes round down to a multiple of 100,000.
func reducedSize(size int64) int64 {

	switch {
	case size <= 0:
		return 0
	case size < tinyFileLimit:
		return tinyFileSize
	case size < sizePrecision:
		return sizePrecision
	default:
		return size / sizePrecision * sizePrecision
	}
}

// intendedFileSize returns the IntendedUploadSize a new file's draft
// announces: the reduced size when it is over 100,000 bytes, and null
// otherwise, as the SDK's createDraft sends it.
func intendedFileSize(size int64) *int64 {

	reduced := reducedSize(size)
	if reduced <= sizePrecision {
		return nil
	}

	return &reduced
}

// intendedRevisionSize returns the IntendedUploadSize a new revision's draft
// announces: the reduced size, or null for an empty file, as the SDK's
// createDraftRevision sends it.
func intendedRevisionSize(size int64) *int64 {

	reduced := reducedSize(size)
	if reduced == 0 {
		return nil
	}

	return &reduced
}
