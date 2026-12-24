package rigproof

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const (
	SecretKeyEnv = "RIGPROOF_SECRET_KEY"
	AgentModeEnv = "RIGPROOF_AGENT_MODE"
)

type ResealForbiddenError struct {
	Violation TamperViolation
}

func (e *ResealForbiddenError) Error() string {
	return e.Violation.Message
}

var ErrManifestNotFound = errors.New("manifest not found")

func CurrentEnvMap() map[string]string {
	out := make(map[string]string)
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			out[k] = v
		}
	}
	return out
}

func EnvMapToSlice(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

func IsAgentMode(env map[string]string) bool {
	v := strings.ToLower(strings.TrimSpace(env[AgentModeEnv]))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func ResolveSecretKey(keyFile string, env map[string]string) ([]byte, error) {
	if keyFile != "" {
		raw, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read key file: %w", err)
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" {
			return nil, fmt.Errorf("key file is empty: %s", keyFile)
		}
		return []byte(trimmed), nil
	}
	if val := strings.TrimSpace(env[SecretKeyEnv]); val != "" {
		return []byte(val), nil
	}
	return nil, nil
}

func ResolveManifestPath(projectRoot, manifestOpt string, cfg *Config) string {
	if manifestOpt != "" {
		if filepath.IsAbs(manifestOpt) {
			return manifestOpt
		}
		return filepath.Join(projectRoot, manifestOpt)
	}
	c := DefaultConfig()
	if cfg != nil {
		c = *cfg
	} else {
		c = LoadConfig(projectRoot)
	}
	return filepath.Join(projectRoot, c.ManifestPath)
}

func canonicalizePath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	cur := abs
	var tail []string
	for {
		if _, err := os.Stat(cur); err == nil {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
	if resolved, err := filepath.EvalSymlinks(cur); err == nil {
		cur = resolved
	}
	for i := len(tail) - 1; i >= 0; i-- {
		cur = filepath.Join(cur, tail[i])
	}
	return filepath.Clean(cur)
}

func CheckResealAllowed(projectRoot, manifestPath string, env map[string]string) error {
	if IsAgentMode(env) {
		return &ResealForbiddenError{
			Violation: TamperViolation{
				Code:            "TAMPER_RESEAL_FORBIDDEN",
				Message:         "Re-sealing is forbidden while RIGPROOF_AGENT_MODE is enabled.",
				Path:            strPtr(manifestPath),
				Detail:          strPtr("Coding agents must not regenerate or overwrite the seal manifest."),
				RecoveryCommand: strPtr("Fix implementation code instead of re-sealing tests."),
			},
		}
	}

	rootCanon := canonicalizePath(projectRoot)
	manifestCanon := canonicalizePath(manifestPath)
	if manifestCanon != rootCanon && !strings.HasPrefix(manifestCanon, rootCanon+string(filepath.Separator)) {
		return &ResealForbiddenError{
			Violation: TamperViolation{
				Code:            "TAMPER_RESEAL_FORBIDDEN",
				Message:         fmt.Sprintf("Re-sealing external manifest path outside workspace is forbidden: %s", manifestPath),
				Path:            strPtr(manifestPath),
				Detail:          strPtr("External manifests are treated as read-only trust anchors."),
				RecoveryCommand: strPtr("Run `go-rigproof verify` or `go-rigproof run` against this manifest."),
			},
		}
	}

	if info, err := os.Stat(manifestPath); err == nil {
		if info.Mode().Perm()&0o200 == 0 {
			return &ResealForbiddenError{
				Violation: TamperViolation{
					Code:            "TAMPER_RESEAL_FORBIDDEN",
					Message:         fmt.Sprintf("Re-sealing read-only manifest is forbidden: %s", manifestPath),
					Path:            strPtr(manifestPath),
					Detail:          strPtr("Manifest file is read-only."),
					RecoveryCommand: strPtr("Do not attempt to overwrite a read-only seal manifest."),
				},
			}
		}
	}

	return nil
}

func DiscoverProtectedFiles(projectRoot string, cfg *Config) ([]SealedFileEntry, error) {
	c := DefaultConfig()
	if cfg != nil {
		c = *cfg
	} else {
		c = LoadConfig(projectRoot)
	}
	patterns := c.AllProtectedPatterns()
	files, err := WalkWorkspaceFiles(projectRoot, c.ExcludePatterns)
	if err != nil {
		return nil, err
	}
	entries := make([]SealedFileEntry, 0)
	for _, f := range files {
		matched := false
		for _, p := range patterns {
			if MatchGlob(f.Rel, p) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		size, sha, err := SHA256File(f.Abs)
		if err != nil {
			return nil, err
		}
		entries = append(entries, SealedFileEntry{
			Path:   f.Rel,
			Size:   size,
			SHA256: sha,
		})
	}
	return entries, nil
}

func CanonicalManifestPayload(m Manifest) ([]byte, error) {
	copyM := m
	copyM.HMACSHA256 = ""
	if copyM.ProtectedPatterns == nil {
		copyM.ProtectedPatterns = []string{}
	}
	if copyM.ExcludePatterns == nil {
		copyM.ExcludePatterns = []string{}
	}
	if copyM.Files == nil {
		copyM.Files = []SealedFileEntry{}
	}
	if copyM.ExpectedNodeids == nil {
		copyM.ExpectedNodeids = []string{}
	}
	if copyM.BaselineSkippedNodeids == nil {
		copyM.BaselineSkippedNodeids = []string{}
	}
	return CanonicalJSONBytes(copyM)
}

func ComputeManifestHMAC(m Manifest, secretKey []byte) (string, error) {
	payload, err := CanonicalManifestPayload(m)
	if err != nil {
		return "", err
	}
	return HMACSHA256Hex(secretKey, payload), nil
}

func VerifyManifestHMAC(m Manifest, secretKey []byte) bool {
	if m.HMACSHA256 == "" {
		return false
	}
	expected, err := ComputeManifestHMAC(m, secretKey)
	if err != nil {
		return false
	}
	return TimingSafeEqualHex(m.HMACSHA256, expected)
}

// CollectExpectedNodeids runs `go test -list . ./...` and parses `<pkg>::<TestName>`.
func CollectExpectedNodeids(projectRoot, goBin string, env map[string]string) ([]string, []string, error) {
	if goBin == "" {
		goBin = "go"
	}
	sanitized, _ := SanitizeEnvironment(env)
	cmd := exec.Command(goBin, "test", "-list", ".", "./...")
	cmd.Dir = projectRoot
	cmd.Env = EnvMapToSlice(sanitized)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		snippet := strings.TrimSpace(stderr.String() + "\n" + stdout.String())
		if len(snippet) > 1000 {
			snippet = snippet[:1000]
		}
		return nil, nil, fmt.Errorf("go test -list . ./... failed: %v (%s)", err, snippet)
	}

	// `go test -list . ./...` prints test names followed by `ok  \t<import_path>\t0.001s` per package.
	var pending []string
	nodeidSet := make(map[string]struct{})
	for _, rawLine := range strings.Split(stdout.String(), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "ok") || strings.HasPrefix(line, "?") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				pkg := fields[1]
				for _, name := range pending {
					nodeidSet[pkg+"::"+name] = struct{}{}
				}
			}
			pending = nil
			continue
		}
		if strings.HasPrefix(line, "Test") {
			pending = append(pending, line)
		}
	}

	expected := make([]string, 0, len(nodeidSet))
	for id := range nodeidSet {
		expected = append(expected, id)
	}
	sort.Strings(expected)
	return expected, []string{}, nil
}

func BuildManifest(
	projectRoot string,
	cfg *Config,
	secretKey []byte,
	expectedOverride []string,
	skippedOverride []string,
	goBin string,
	env map[string]string,
) (Manifest, error) {
	c := DefaultConfig()
	if cfg != nil {
		c = *cfg
	} else {
		c = LoadConfig(projectRoot)
	}
	files, err := DiscoverProtectedFiles(projectRoot, &c)
	if err != nil {
		return Manifest{}, err
	}

	var expected, skipped []string
	if expectedOverride != nil {
		expected = append([]string{}, expectedOverride...)
		skipped = append([]string{}, skippedOverride...)
	} else {
		expected, skipped, err = CollectExpectedNodeids(projectRoot, goBin, env)
		if err != nil {
			return Manifest{}, err
		}
	}
	sort.Strings(expected)
	sort.Strings(skipped)
	if skipped == nil {
		skipped = []string{}
	}

	m := Manifest{
		Version:                "1.0",
		CreatedAtUTC:           UTCNowISO8601(),
		ProtectedPatterns:      c.AllProtectedPatterns(),
		ExcludePatterns:        c.ExcludePatterns,
		Files:                  files,
		ExpectedTestCount:      len(expected),
		ExpectedNodeids:        expected,
		BaselineSkippedNodeids: skipped,
	}
	if len(secretKey) > 0 {
		sig, err := ComputeManifestHMAC(m, secretKey)
		if err != nil {
			return Manifest{}, err
		}
		m.HMACSHA256 = sig
	}
	return m, nil
}

func SaveManifest(m Manifest, manifestPath string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o755); err != nil {
		return "", err
	}
	pretty, err := PrettyJSONString(m)
	if err != nil {
		return "", err
	}
	data := []byte(pretty)
	tmp := manifestPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, manifestPath); err != nil {
		return "", err
	}
	return SHA256Hex(data), nil
}

func LoadManifest(manifestPath string) (Manifest, string, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Manifest{}, "", fmt.Errorf("%w: %s", ErrManifestNotFound, manifestPath)
		}
		return Manifest{}, "", err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, "", err
	}
	if m.ProtectedPatterns == nil {
		m.ProtectedPatterns = []string{}
	}
	if m.ExcludePatterns == nil {
		m.ExcludePatterns = []string{}
	}
	if m.Files == nil {
		m.Files = []SealedFileEntry{}
	}
	if m.ExpectedNodeids == nil {
		m.ExpectedNodeids = []string{}
	}
	if m.BaselineSkippedNodeids == nil {
		m.BaselineSkippedNodeids = []string{}
	}
	return m, SHA256Hex(raw), nil
}
