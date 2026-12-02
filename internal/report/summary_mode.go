package report

// SummaryMode selects whether [WriteSummary] formats a normal sync summary or
// a dry-run summary.
type SummaryMode uint8

const (
	// SummarySync labels output as a completed sync run.
	SummarySync SummaryMode = iota
	// SummaryDryRun labels output as a completed dry run.
	SummaryDryRun
)
