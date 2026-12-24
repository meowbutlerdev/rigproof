package rigproof

const (
	ExitOK              = 0
	ExitContractFailure = 1
	ExitUsageError      = 2
	ExitTamperDetected  = 10
)

type SealedFileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Version                string            `json:"version"`
	CreatedAtUTC           string            `json:"created_at_utc"`
	ProtectedPatterns      []string          `json:"protected_patterns"`
	ExcludePatterns        []string          `json:"exclude_patterns"`
	Files                  []SealedFileEntry `json:"files"`
	ExpectedTestCount      int               `json:"expected_test_count"`
	ExpectedNodeids        []string          `json:"expected_nodeids"`
	BaselineSkippedNodeids []string          `json:"baseline_skipped_nodeids"`
	HMACSHA256             string            `json:"hmac_sha256,omitempty"`
}

type TamperViolation struct {
	Code            string  `json:"code"`
	Message         string  `json:"message"`
	Path            *string `json:"path,omitempty"`
	Detail          *string `json:"detail,omitempty"`
	RecoveryCommand *string `json:"recovery_command,omitempty"`
}

type VerificationResult struct {
	OK             bool              `json:"ok"`
	ManifestSHA256 *string           `json:"manifest_sha256"`
	Violations     []TamperViolation `json:"violations"`
}

type DiagnosticContract struct {
	Nodeid   string  `json:"nodeid"`
	File     *string `json:"file"`
	Line     *int    `json:"line"`
	Category string  `json:"category"`
	Summary  string  `json:"summary"`
}

type DiagnosticDiff struct {
	Expected  *string `json:"expected"`
	Actual    *string `json:"actual"`
	Detail    *string `json:"detail"`
	Truncated bool    `json:"truncated"`
}

type DiagnosticItem struct {
	Contract       DiagnosticContract `json:"contract"`
	Diff           DiagnosticDiff     `json:"diff"`
	RecoveryAction string             `json:"recovery_action"`
}

type RunSummary struct {
	Passed     int   `json:"passed"`
	Failed     int   `json:"failed"`
	Skipped    int   `json:"skipped"`
	Errors     int   `json:"errors"`
	DurationMs int64 `json:"duration_ms"`
}

type RunReport struct {
	RunID                string            `json:"run_id"`
	TimestampUTC         string            `json:"timestamp_utc"`
	Mode                 string            `json:"mode"`
	PartialRun           bool              `json:"partial_run"`
	CertifiedPass        bool              `json:"certified_pass"`
	Status               string            `json:"status"`
	ExitCode             int               `json:"exit_code"`
	Summary              RunSummary        `json:"summary"`
	FailedNodeids        []string          `json:"failed_nodeids"`
	TamperViolations     []TamperViolation `json:"tamper_violations"`
	Diagnostics          []DiagnosticItem  `json:"diagnostics"`
	DiagnosticsTruncated bool              `json:"diagnostics_truncated"`
	ManifestSHA256       *string           `json:"manifest_sha256"`
	Notice               *string           `json:"notice,omitempty"`
}

type AstFinding struct {
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
	Snippet string `json:"snippet"`
}

type AuditSummary struct {
	IntegrityOK          bool     `json:"integrity_ok"`
	CorruptedFiles       []string `json:"corrupted_files"`
	TotalEvents          int      `json:"total_events"`
	Seals                int      `json:"seals"`
	Runs                 int      `json:"runs"`
	PartialRuns          int      `json:"partial_runs"`
	TamperAttempts       int      `json:"tamper_attempts"`
	LastRunCertifiedPass bool     `json:"last_run_certified_pass"`
	LastEventTimestamp   *string  `json:"last_event_timestamp"`
}

func strPtr(s string) *string {
	return &s
}
