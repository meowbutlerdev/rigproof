package rigproof

import "fmt"

type RawFailure struct {
	Nodeid   string
	File     *string
	Line     *int
	Summary  string
	Expected *string
	Actual   *string
	Detail   *string
}

func truncateText(text string, maxLen int) (string, bool) {
	runes := []rune(text)
	if len(runes) <= maxLen {
		return text, false
	}
	keep := maxLen - 16
	if keep < 0 {
		keep = 0
	}
	return string(runes[:keep]) + " ...[truncated]", true
}

func BuildTamperDiagnostics(violations []TamperViolation, maxChars int) ([]DiagnosticItem, bool) {
	items := make([]DiagnosticItem, 0, len(violations))
	used := 0
	anyTruncated := false

	for _, v := range violations {
		remaining := maxChars - used
		if remaining < 120 {
			anyTruncated = true
			break
		}
		rawDetail := v.Message
		if v.Detail != nil && *v.Detail != "" {
			rawDetail = *v.Detail
		}
		budget := remaining / 2
		if budget < 80 {
			budget = 80
		}
		detail, trunc := truncateText(rawDetail, budget)
		if trunc {
			anyTruncated = true
		}

		recovery := "Revert unauthorized changes and run `go-rigproof verify`."
		if v.RecoveryCommand != nil && *v.RecoveryCommand != "" {
			recovery = *v.RecoveryCommand
		}
		item := DiagnosticItem{
			Contract: DiagnosticContract{
				Nodeid:   v.Code,
				File:     v.Path,
				Line:     nil,
				Category: "TAMPER_DETECTED",
				Summary:  fmt.Sprintf("[%s] %s", v.Code, v.Message),
			},
			Diff: DiagnosticDiff{
				Expected:  strPtr("Intact sealed contract & clean runtime"),
				Actual:    strPtr(v.Code),
				Detail:    strPtr(detail),
				Truncated: trunc,
			},
			RecoveryAction: fmt.Sprintf("Violation `%s` detected. Revert unauthorized changes with: `%s` and then run `go-rigproof verify`.", v.Code, recovery),
		}
		if b, err := CanonicalJSONBytes(item); err == nil {
			used += len(b)
		}
		items = append(items, item)
	}
	return items, anyTruncated
}

func BuildFailureDiagnostics(failures []RawFailure, maxChars int) ([]DiagnosticItem, bool) {
	items := make([]DiagnosticItem, 0, len(failures))
	used := 0
	anyTruncated := false

	for _, f := range failures {
		remaining := maxChars - used
		if remaining < 120 {
			anyTruncated = true
			break
		}
		rawDetail := f.Summary
		if f.Detail != nil && *f.Detail != "" {
			rawDetail = *f.Detail
		}
		budget := remaining / 2
		if budget < 80 {
			budget = 80
		}
		detail, trunc := truncateText(rawDetail, budget)
		if trunc {
			anyTruncated = true
		}

		item := DiagnosticItem{
			Contract: DiagnosticContract{
				Nodeid:   f.Nodeid,
				File:     f.File,
				Line:     f.Line,
				Category: "CONTRACT_FAILURE",
				Summary:  f.Summary,
			},
			Diff: DiagnosticDiff{
				Expected:  f.Expected,
				Actual:    f.Actual,
				Detail:    strPtr(detail),
				Truncated: trunc,
			},
			RecoveryAction: fmt.Sprintf("Fix implementation code (do NOT edit sealed tests), then iterate with `go-rigproof run --focus %s` and finish with `go-rigproof run`.", f.Nodeid),
		}
		if b, err := CanonicalJSONBytes(item); err == nil {
			used += len(b)
		}
		items = append(items, item)
	}
	return items, anyTruncated
}
