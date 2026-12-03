package report_test

import (
	"fmt"
	"os"
	"strings"

	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/report"
)

// ExampleWriteSummary demonstrates formatting a past-tense sync summary.
func ExampleWriteSummary() {

	var out strings.Builder
	sum := pipeline.Summary{
		DirsCreated:   2,
		FilesUploaded: 5,
	}
	if err := report.WriteSummary(&out, &sum, report.SummarySync, nil); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return
	}

	fmt.Println(strings.HasPrefix(out.String(), "completed sync: created 2 folders, uploaded 5 files"))
	// Output:
	// true
}
