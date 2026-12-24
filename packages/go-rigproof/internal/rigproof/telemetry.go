package rigproof

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func EventsDir(projectRoot string) string {
	return filepath.Join(projectRoot, ".rigproof", "events")
}

func ComputeRecordHashMap(record map[string]any) (string, error) {
	clone := make(map[string]any, len(record))
	for k, v := range record {
		if k == "record_sha256" {
			continue
		}
		clone[k] = v
	}
	b, err := CanonicalJSONBytes(clone)
	if err != nil {
		return "", err
	}
	return SHA256Hex(b), nil
}

func listEventFiles(projectRoot string) []string {
	dir := EventsDir(projectRoot)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = filepath.Join(dir, n)
	}
	return out
}

func decodeRecordMap(line string) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(line)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func lastRecordHash(projectRoot string) *string {
	files := listEventFiles(projectRoot)
	for i := len(files) - 1; i >= 0; i-- {
		raw, err := os.ReadFile(files[i])
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for j := len(lines) - 1; j >= 0; j-- {
			trimmed := strings.TrimSpace(lines[j])
			if trimmed == "" {
				continue
			}
			m, err := decodeRecordMap(trimmed)
			if err != nil {
				continue
			}
			if h, ok := m["record_sha256"].(string); ok && h != "" {
				return &h
			}
		}
	}
	return nil
}

func ReadGitHeadDirect(projectRoot string) *string {
	abs, err := filepath.Abs(projectRoot)
	if err != nil {
		abs = projectRoot
	}
	current := abs
	gitDir := ""
	for {
		dotGit := filepath.Join(current, ".git")
		info, err := os.Stat(dotGit)
		if err == nil {
			if info.IsDir() {
				gitDir = dotGit
				break
			}
			raw, readErr := os.ReadFile(dotGit)
			if readErr == nil {
				trimmed := strings.TrimSpace(string(raw))
				if strings.HasPrefix(trimmed, "gitdir:") {
					target := strings.TrimSpace(strings.TrimPrefix(trimmed, "gitdir:"))
					if filepath.IsAbs(target) {
						gitDir = target
					} else {
						gitDir = filepath.Join(current, target)
					}
					break
				}
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	if gitDir == "" {
		return nil
	}
	rawHead, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return nil
	}
	head := strings.TrimSpace(string(rawHead))
	if strings.HasPrefix(head, "ref:") {
		refName := strings.TrimSpace(strings.TrimPrefix(head, "ref:"))
		if rawRef, err := os.ReadFile(filepath.Join(gitDir, refName)); err == nil {
			sha := strings.TrimSpace(string(rawRef))
			if len(sha) >= 7 {
				s := sha[:7]
				return &s
			}
		}
		if rawPacked, err := os.ReadFile(filepath.Join(gitDir, "packed-refs")); err == nil {
			for _, line := range strings.Split(string(rawPacked), "\n") {
				t := strings.TrimSpace(line)
				if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "^") {
					continue
				}
				fields := strings.Fields(t)
				if len(fields) >= 2 && fields[1] == refName && len(fields[0]) >= 7 {
					s := fields[0][:7]
					return &s
				}
			}
		}
		return nil
	}
	if len(head) >= 7 {
		s := head[:7]
		return &s
	}
	return nil
}

func AppendEvent(
	projectRoot string,
	eventType string,
	status string,
	mode string,
	partialRun bool,
	certifiedPass bool,
	manifestSHA *string,
	tamperViolations []TamperViolation,
	summary RunSummary,
	failedNodeids []string,
) {
	dir := EventsDir(projectRoot)
	_ = os.MkdirAll(dir, 0o755)

	prev := lastRecordHash(projectRoot)
	runID := GenerateRunID()
	if mode == "" {
		mode = eventType
	}
	if tamperViolations == nil {
		tamperViolations = []TamperViolation{}
	}
	if failedNodeids == nil {
		failedNodeids = []string{}
	}

	var prevAny any = nil
	if prev != nil {
		prevAny = *prev
	}
	var manifestAny any = nil
	if manifestSHA != nil {
		manifestAny = *manifestSHA
	}
	var gitHeadAny any = nil
	if gh := ReadGitHeadDirect(projectRoot); gh != nil {
		gitHeadAny = *gh
	}

	rec := map[string]any{
		"run_id":             runID,
		"timestamp_utc":      UTCNowISO8601(),
		"command":            "go-rigproof " + eventType,
		"mode":               mode,
		"status":             status,
		"partial_run":        partialRun,
		"certified_pass":     certifiedPass,
		"tamper_violations":  tamperViolations,
		"summary":            summary,
		"failed_nodeids":     failedNodeids,
		"manifest_sha256":    manifestAny,
		"git_head":           gitHeadAny,
		"prev_record_sha256": prevAny,
	}

	hash, err := ComputeRecordHashMap(rec)
	if err != nil {
		return
	}
	rec["record_sha256"] = hash

	line, err := CanonicalJSONBytes(rec)
	if err != nil {
		return
	}
	line = append(line, '\n')
	_ = os.WriteFile(filepath.Join(dir, runID+".jsonl"), line, 0o644)
}

func SummarizeAudit(projectRoot string, last int) AuditSummary {
	files := listEventFiles(projectRoot)
	corrupted := make([]string, 0)
	var allRecords []map[string]any
	var expectedPrev *string

	for _, path := range files {
		name := filepath.Base(path)
		raw, err := os.ReadFile(path)
		if err != nil {
			corrupted = append(corrupted, name)
			continue
		}
		fileCorrupted := false
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			rec, err := decodeRecordMap(trimmed)
			if err != nil {
				fileCorrupted = true
				break
			}
			stored, ok := rec["record_sha256"].(string)
			if !ok || stored == "" {
				fileCorrupted = true
				break
			}
			computed, err := ComputeRecordHashMap(rec)
			if err != nil || !TimingSafeEqualHex(stored, computed) {
				fileCorrupted = true
				break
			}

			var prevStr *string
			if pv, exists := rec["prev_record_sha256"]; exists && pv != nil {
				if s, ok := pv.(string); ok {
					prevStr = &s
				} else {
					fileCorrupted = true
					break
				}
			}
			if expectedPrev != nil {
				if prevStr == nil || !TimingSafeEqualHex(*prevStr, *expectedPrev) {
					fileCorrupted = true
					break
				}
			} else if prevStr != nil {
				fileCorrupted = true
				break
			}

			hCopy := stored
			expectedPrev = &hCopy
			allRecords = append(allRecords, rec)
		}
		if fileCorrupted {
			corrupted = append(corrupted, name)
		}
	}

	window := allRecords
	if last > 0 && len(allRecords) > last {
		window = allRecords[len(allRecords)-last:]
	}

	var seals, runs, partialRuns, tamperAttempts int
	lastRunCertified := false
	var lastTs *string

	for _, rec := range window {
		mode, _ := rec["mode"].(string)
		cmd, _ := rec["command"].(string)
		status, _ := rec["status"].(string)
		partial, _ := rec["partial_run"].(bool)
		certified, _ := rec["certified_pass"].(bool)
		if ts, ok := rec["timestamp_utc"].(string); ok && ts != "" {
			tsCopy := ts
			lastTs = &tsCopy
		}

		if mode == "seal" || strings.Contains(cmd, "seal") {
			seals++
		} else if mode == "full" || mode == "focus" || strings.Contains(cmd, "run") {
			runs++
			if partial {
				partialRuns++
			}
			lastRunCertified = certified
		}

		tamperList, _ := rec["tamper_violations"].([]any)
		if status == "TAMPER_DETECTED" || len(tamperList) > 0 {
			tamperAttempts++
		}
	}

	return AuditSummary{
		IntegrityOK:          len(corrupted) == 0,
		CorruptedFiles:       corrupted,
		TotalEvents:          len(window),
		Seals:                seals,
		Runs:                 runs,
		PartialRuns:          partialRuns,
		TamperAttempts:       tamperAttempts,
		LastRunCertifiedPass: lastRunCertified,
		LastEventTimestamp:   lastTs,
	}
}
