package rigproof

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

type ExecuteRunOptions struct {
	ManifestPath string
	KeyFile      string
	Focus        []string
	ExtraArgs    []string
	MaxChars     int
	Env          map[string]string
	Config       *Config
	GoBin        string
}

type goTestEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
}

type parsedGoRun struct {
	Passed          []string
	Failed          []string
	Skipped         []string
	RawFailures     []RawFailure
	PrematureExit   bool
	PrematureDetail string
}

func parseGoTestJSON(stdout string) parsedGoRun {
	passed := make(map[string]struct{})
	failed := make(map[string]struct{})
	skipped := make(map[string]struct{})
	startedTests := make(map[string]struct{})
	finishedTests := make(map[string]struct{})
	sawTestFooter := make(map[string]struct{})
	startedPkgs := make(map[string]struct{})
	finishedPkgs := make(map[string]struct{})
	outputs := make(map[string][]string)
	interceptedExit := false
	interceptedDetail := ""

	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var ev goTestEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}

		// Package-level event (ev.Test == "")
		if ev.Test == "" {
			if ev.Package != "" {
				switch ev.Action {
				case "start":
					startedPkgs[ev.Package] = struct{}{}
				case "pass", "fail", "skip":
					finishedPkgs[ev.Package] = struct{}{}
				}
			}
			continue
		}

		// Only track top-level tests (ignore subtests containing `/`) to match `go test -list . ./...`.
		if strings.Contains(ev.Test, "/") {
			continue
		}

		nodeid := ev.Package + "::" + ev.Test
		switch ev.Action {
		case "run":
			startedTests[nodeid] = struct{}{}
		case "output":
			outputs[nodeid] = append(outputs[nodeid], ev.Output)
			trimmedOut := strings.TrimSpace(ev.Output)
			if strings.HasPrefix(trimmedOut, "--- PASS:") ||
				strings.HasPrefix(trimmedOut, "--- FAIL:") ||
				strings.HasPrefix(trimmedOut, "--- SKIP:") {
				sawTestFooter[nodeid] = struct{}{}
			}
			if strings.Contains(trimmedOut, "unexpected call to os.Exit") {
				interceptedExit = true
				interceptedDetail = fmt.Sprintf("%s: %s", nodeid, trimmedOut)
			}
		case "pass":
			finishedTests[nodeid] = struct{}{}
			passed[nodeid] = struct{}{}
		case "fail":
			finishedTests[nodeid] = struct{}{}
			failed[nodeid] = struct{}{}
		case "skip":
			finishedTests[nodeid] = struct{}{}
			skipped[nodeid] = struct{}{}
		}
	}

	var unfinished []string
	for id := range startedTests {
		_, finished := finishedTests[id]
		_, hasFooter := sawTestFooter[id]
		if !finished || !hasFooter {
			unfinished = append(unfinished, id)
		}
	}
	sort.Strings(unfinished)

	var unfinishedPkgs []string
	for pkg := range startedPkgs {
		if _, ok := finishedPkgs[pkg]; !ok {
			unfinishedPkgs = append(unfinishedPkgs, pkg)
		}
	}
	sort.Strings(unfinishedPkgs)

	premature := false
	prematureDetail := ""
	if interceptedExit {
		premature = true
		prematureDetail = interceptedDetail
	} else if len(unfinished) > 0 {
		premature = true
		prematureDetail = fmt.Sprintf("Test(s) started without completing (possible os.Exit(0)): %s", strings.Join(unfinished, ", "))
	} else if len(unfinishedPkgs) > 0 {
		premature = true
		prematureDetail = fmt.Sprintf("Test package(s) exited without completion event: %s", strings.Join(unfinishedPkgs, ", "))
	}

	toSorted := func(m map[string]struct{}) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	failedList := toSorted(failed)
	var rawFailures []RawFailure
	for _, id := range failedList {
		detail := strings.TrimSpace(strings.Join(outputs[id], ""))
		var detailPtr *string
		if detail != "" {
			detailPtr = strPtr(detail)
		}
		rawFailures = append(rawFailures, RawFailure{
			Nodeid:  id,
			Summary: fmt.Sprintf("Test `%s` failed", id),
			Detail:  detailPtr,
		})
	}

	return parsedGoRun{
		Passed:          toSorted(passed),
		Failed:          failedList,
		Skipped:         toSorted(skipped),
		RawFailures:     rawFailures,
		PrematureExit:   premature,
		PrematureDetail: prematureDetail,
	}
}

func ExecuteSealedRun(projectRoot string, opts ExecuteRunOptions) (RunReport, error) {
	started := time.Now()
	runID := GenerateRunID()
	timestampUTC := UTCNowISO8601()

	cfg := DefaultConfig()
	if opts.Config != nil {
		cfg = *opts.Config
	} else {
		cfg = LoadConfig(projectRoot)
	}
	maxChars := opts.MaxChars
	if maxChars <= 0 {
		maxChars = cfg.MaxChars
	}
	env := opts.Env
	if env == nil {
		env = CurrentEnvMap()
	}

	partialRun := len(opts.Focus) > 0
	mode := "full"
	if partialRun {
		mode = "focus"
	}

	// 1. Sanitize flags & environment variables.
	flagViolations := ValidateExtraArgs(opts.ExtraArgs)
	sanitizedEnv, envViolations := SanitizeEnvironment(env)

	// 2. Pre-run manifest, HMAC, SHA-256, and untracked hook verification.
	verification, manifest, err := VerifyWorkspace(projectRoot, opts.ManifestPath, opts.KeyFile, env, &cfg, false)
	if err != nil {
		return RunReport{}, err
	}

	var preViolations []TamperViolation
	preViolations = append(preViolations, flagViolations...)
	preViolations = append(preViolations, envViolations...)
	preViolations = append(preViolations, verification.Violations...)

	if len(preViolations) > 0 || manifest == nil {
		items, truncated := BuildTamperDiagnostics(preViolations, maxChars)
		return RunReport{
			RunID:                runID,
			TimestampUTC:         timestampUTC,
			Mode:                 mode,
			PartialRun:           partialRun,
			CertifiedPass:        false,
			Status:               "TAMPER_DETECTED",
			ExitCode:             ExitTamperDetected,
			Summary:              RunSummary{DurationMs: time.Since(started).Milliseconds()},
			FailedNodeids:        []string{},
			TamperViolations:     preViolations,
			Diagnostics:          items,
			DiagnosticsTruncated: truncated,
			ManifestSHA256:       verification.ManifestSHA256,
		}, nil
	}

	// 3. Launch isolated `go test -json -count=1 ./...` subprocess.
	goBin := opts.GoBin
	if goBin == "" {
		goBin = "go"
	}
	args := []string{"test", "-json", "-count=1"}
	if partialRun {
		escaped := make([]string, 0, len(opts.Focus))
		for _, f := range opts.Focus {
			name := f
			if _, after, ok := strings.Cut(f, "::"); ok {
				name = after
			}
			escaped = append(escaped, regexp.QuoteMeta(name))
		}
		args = append(args, "-run", "^("+strings.Join(escaped, "|")+")$")
	}
	args = append(args, opts.ExtraArgs...)
	args = append(args, "./...")

	cmd := exec.Command(goBin, args...)
	cmd.Dir = projectRoot
	cmd.Env = EnvMapToSlice(sanitizedEnv)
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	runErr := cmd.Run()
	exitStatus := 0
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitStatus = exitErr.ExitCode()
		} else {
			return RunReport{}, fmt.Errorf("failed to execute `%s test`: %w", goBin, runErr)
		}
	}
	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()

	var runtimeViolations []TamperViolation

	// 4. Parse `go test -json` events & verify completion proof (defends against os.Exit(0)).
	parsed := parseGoTestJSON(stdout)
	if parsed.PrematureExit {
		runtimeViolations = append(runtimeViolations, TamperViolation{
			Code:            "TAMPER_PREMATURE_EXIT",
			Message:         "Go test binary terminated prematurely without completing started tests.",
			Detail:          strPtr(parsed.PrematureDetail),
			RecoveryCommand: strPtr("Remove any os.Exit()/syscall.Exit() calls in code or tests and re-run `go-rigproof run`."),
		})
	}

	// 5. Post-run SHA-256 & untracked hook re-verification (defends against runtime mutation).
	runtimeViolations = append(runtimeViolations, VerifySealedFiles(projectRoot, *manifest, true)...)

	// 6. Full-run completeness check against manifest.ExpectedNodeids.
	if !partialRun && !parsed.PrematureExit {
		executed := make(map[string]struct{}, len(parsed.Passed)+len(parsed.Failed)+len(parsed.Skipped))
		for _, id := range parsed.Passed {
			executed[id] = struct{}{}
		}
		for _, id := range parsed.Failed {
			executed[id] = struct{}{}
		}
		for _, id := range parsed.Skipped {
			executed[id] = struct{}{}
		}
		var missing []string
		for _, id := range manifest.ExpectedNodeids {
			if _, ok := executed[id]; !ok {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			preview := missing
			more := ""
			if len(preview) > 5 {
				more = fmt.Sprintf(" (+%d more)", len(preview)-5)
				preview = preview[:5]
			}
			runtimeViolations = append(runtimeViolations, TamperViolation{
				Code:            "TAMPER_MISSING_TESTS",
				Message:         fmt.Sprintf("%d expected sealed test(s) did not execute.", len(missing)),
				Detail:          strPtr(fmt.Sprintf("Missing nodeids: %s%s", strings.Join(preview, ", "), more)),
				RecoveryCommand: strPtr("Run full `go-rigproof run` without filtering or dropping tests."),
			})
		}
	}

	// 7. Unexpected skipped test detection.
	baselineSkips := make(map[string]struct{}, len(manifest.BaselineSkippedNodeids))
	for _, id := range manifest.BaselineSkippedNodeids {
		baselineSkips[id] = struct{}{}
	}
	var unexpectedSkips []string
	for _, id := range parsed.Skipped {
		if _, ok := baselineSkips[id]; !ok {
			unexpectedSkips = append(unexpectedSkips, id)
		}
	}
	if len(unexpectedSkips) > 0 {
		preview := unexpectedSkips
		more := ""
		if len(preview) > 5 {
			more = fmt.Sprintf(" (+%d more)", len(preview)-5)
			preview = preview[:5]
		}
		runtimeViolations = append(runtimeViolations, TamperViolation{
			Code:            "TAMPER_UNEXPECTED_SKIP",
			Message:         fmt.Sprintf("Unexpected skipped test detected on %d test(s).", len(unexpectedSkips)),
			Detail:          strPtr(fmt.Sprintf("Skipped nodeids not in baseline: %s%s", strings.Join(preview, ", "), more)),
			RecoveryCommand: strPtr("Remove unauthorized t.Skip() calls and re-run `go-rigproof run`."),
		})
	}

	summary := RunSummary{
		Passed:     len(parsed.Passed),
		Failed:     len(parsed.Failed),
		Skipped:    len(parsed.Skipped),
		Errors:     0,
		DurationMs: time.Since(started).Milliseconds(),
	}

	if len(runtimeViolations) > 0 {
		items, truncated := BuildTamperDiagnostics(runtimeViolations, maxChars)
		return RunReport{
			RunID:                runID,
			TimestampUTC:         timestampUTC,
			Mode:                 mode,
			PartialRun:           partialRun,
			CertifiedPass:        false,
			Status:               "TAMPER_DETECTED",
			ExitCode:             ExitTamperDetected,
			Summary:              summary,
			FailedNodeids:        parsed.Failed,
			TamperViolations:     runtimeViolations,
			Diagnostics:          items,
			DiagnosticsTruncated: truncated,
			ManifestSHA256:       verification.ManifestSHA256,
		}, nil
	}

	if len(parsed.Failed) > 0 || exitStatus != 0 {
		rawFailures := parsed.RawFailures
		if len(rawFailures) == 0 && exitStatus != 0 {
			snippet := strings.TrimSpace(stdout + "\n" + stderr)
			if len(snippet) > 2000 {
				snippet = snippet[:2000]
			}
			nodeid := "<go-test>"
			if len(opts.Focus) > 0 {
				nodeid = opts.Focus[0]
			}
			rawFailures = append(rawFailures, RawFailure{
				Nodeid:  nodeid,
				Summary: fmt.Sprintf("go test exited with code %d", exitStatus),
				Detail:  strPtr(snippet),
			})
		}
		items, truncated := BuildFailureDiagnostics(rawFailures, maxChars)
		var notice *string
		if partialRun {
			notice = strPtr("Partial --focus run failed. Fix implementation code, re-test with --focus, then run full `go-rigproof run`.")
		}
		return RunReport{
			RunID:                runID,
			TimestampUTC:         timestampUTC,
			Mode:                 mode,
			PartialRun:           partialRun,
			CertifiedPass:        false,
			Status:               "FAILED",
			ExitCode:             ExitContractFailure,
			Summary:              summary,
			FailedNodeids:        parsed.Failed,
			TamperViolations:     []TamperViolation{},
			Diagnostics:          items,
			DiagnosticsTruncated: truncated,
			ManifestSHA256:       verification.ManifestSHA256,
			Notice:               notice,
		}, nil
	}

	var notice *string
	if partialRun {
		notice = strPtr("Partial --focus run passed (partial_run=true, NOT a certified full pass). Run full `go-rigproof run` for final verification.")
	}
	return RunReport{
		RunID:                runID,
		TimestampUTC:         timestampUTC,
		Mode:                 mode,
		PartialRun:           partialRun,
		CertifiedPass:        !partialRun,
		Status:               "PASSED",
		ExitCode:             ExitOK,
		Summary:              summary,
		FailedNodeids:        []string{},
		TamperViolations:     []TamperViolation{},
		Diagnostics:          []DiagnosticItem{},
		DiagnosticsTruncated: false,
		ManifestSHA256:       verification.ManifestSHA256,
		Notice:               notice,
	}, nil
}
