package upload

import "testing"

// TestIntendedUploadSize checks the announced size rounds up to whole
// blocks.
func TestIntendedUploadSize(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		size int64
		want int64
	}{
		{name: "empty", size: 0, want: 0},
		{name: "one byte", size: 1, want: BlockSize},
		{name: "exactly one block", size: BlockSize, want: BlockSize},
		{name: "one block plus one byte", size: BlockSize + 1, want: 2 * BlockSize},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got := *intendedUploadSize(tc.size); got != tc.want {
				t.Fatalf("intendedUploadSize(%d) = %d, want %d", tc.size, got, tc.want)
			}
		})
	}
}
