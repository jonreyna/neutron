package upload

import "testing"

// TestIntendedUploadSize checks the announced sizes against the values
// ProtonDriveApps/sdk sends for new files and for revisions.
func TestIntendedUploadSize(t *testing.T) {

	t.Parallel()

	const none = -1

	tests := []struct {
		name     string
		size     int64
		file     int64
		revision int64
	}{
		{name: "empty", size: 0, file: none, revision: none},
		{name: "one byte", size: 1, file: none, revision: 4095},
		{name: "just under 4 KiB", size: 4095, file: none, revision: 4095},
		{name: "exactly 4,096 bytes", size: 4096, file: none, revision: 100_000},
		{name: "just under 100,000 bytes", size: 99_999, file: none, revision: 100_000},
		{name: "exactly 100,000 bytes", size: 100_000, file: none, revision: 100_000},
		{name: "just under 200,000 bytes", size: 199_999, file: none, revision: 100_000},
		{name: "exactly 200,000 bytes", size: 200_000, file: 200_000, revision: 200_000},
		{name: "one block", size: BlockSize, file: 4_100_000, revision: 4_100_000},
		{name: "one block plus one byte", size: BlockSize + 1, file: 4_100_000, revision: 4_100_000},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got := sizeOrNone(intendedFileSize(tc.size)); got != tc.file {
				t.Errorf("intendedFileSize(%d) = %d, want %d (-1 is null)", tc.size, got, tc.file)
			}

			if got := sizeOrNone(intendedRevisionSize(tc.size)); got != tc.revision {
				t.Errorf("intendedRevisionSize(%d) = %d, want %d (-1 is null)", tc.size, got, tc.revision)
			}
		})
	}
}

// sizeOrNone returns *p, or -1 when p is nil.
func sizeOrNone(p *int64) int64 {

	if p == nil {
		return -1
	}

	return *p
}
