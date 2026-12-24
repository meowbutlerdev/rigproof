package rigproof_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	rp "github.com/meowbutlerdev/rigproof/packages/go-rigproof/internal/rigproof"
)

var (
	buildOnce     sync.Once
	builtBinPath  string
	builtBinError error
)

func getRigproofBin(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		_, file, _, _ := runtime.Caller(0)
		pkgRoot := filepath.Join(filepath.Dir(file), "..", "..")
		tmpDir, err := os.MkdirTemp("", "go-rigproof-bin-*")
		if err != nil {
			builtBinError = err
			return
		}
		bin := filepath.Join(tmpDir, "go-rigproof")
		cmd := exec.Command("go", "build", "-o", bin, "./cmd/go-rigproof")
		cmd.Dir = pkgRoot
		out, err := cmd.CombinedOutput()
		if err != nil {
			builtBinError = err
			t.Logf("go build failed: %s", string(out))
			return
		}
		builtBinPath = bin
	})
	if builtBinError != nil {
		t.Fatalf("failed to build go-rigproof binary: %v", builtBinError)
	}
	return builtBinPath
}

func createSampleGoRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "testdata"), 0o755); err != nil {
		t.Fatal(err)
	}

	writeFile := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	writeFile("go.mod", "module calcdemo\n\ngo 1.22\n")
	writeFile("calc.go", `package calcdemo

import "fmt"

func Add(a, b int) int { return a + b }

func Tax(amount int) int { return amount / 10 }

func FormatReceipt(amount int) string { return fmt.Sprintf("total=%d", amount) }

func ShouldSkipInRuntime() bool { return false }
`)
	writeFile("testdata/receipt.golden", `{"receipt":"total=100"}`+"\n")
	writeFile("calc_test.go", `package calcdemo

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdd(t *testing.T) {
	if got := Add(2, 3); got != 5 {
		t.Fatalf("Add(2, 3) = %d, want 5", got)
	}
}

func TestTax(t *testing.T) {
	if ShouldSkipInRuntime() {
		t.Skip("runtime skip triggered by implementation")
	}
	if got := Tax(100); got != 10 {
		t.Fatalf("Tax(100) = %d, want 10", got)
	}
}

func TestSnapshot(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "receipt.golden"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	expected := strings.TrimSpace(string(raw))
	actual := fmt.Sprintf("{\"receipt\":\"%s\"}", FormatReceipt(100))
	if actual != expected {
		t.Fatalf("snapshot mismatch: got %s want %s", actual, expected)
	}
}
`)
	return root
}

type cliResult struct {
	exitCode int
	stdout   string
	stderr   string
	parsed   map[string]any
}

func runCLI(t *testing.T, cwd string, args []string, extraEnv map[string]string) cliResult {
	t.Helper()
	bin := getRigproofBin(t)
	env := rp.CurrentEnvMap()
	for k, v := range extraEnv {
		env[k] = v
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = cwd
	cmd.Env = rp.EnvMapToSlice(env)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("exec error: %v", err)
		}
	}
	var parsed map[string]any
	_ = json.Unmarshal(stdout.Bytes(), &parsed)
	return cliResult{
		exitCode: code,
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		parsed:   parsed,
	}
}

func sealRepo(t *testing.T, root, secret string) {
	t.Helper()
	env := map[string]string{}
	if secret != "" {
		env["RIGPROOF_SECRET_KEY"] = secret
	}
	res := runCLI(t, root, []string{"seal", "--json"}, env)
	if res.exitCode != 0 {
		t.Fatalf("seal failed (exit %d): stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
}

func violationCodes(parsed map[string]any) map[string]bool {
	out := make(map[string]bool)
	for _, key := range []string{"tamper_violations", "violations"} {
		if arr, ok := parsed[key].([]any); ok {
			for _, item := range arr {
				if m, ok := item.(map[string]any); ok {
					if c, ok := m["code"].(string); ok {
						out[c] = true
					}
				}
			}
		}
	}
	return out
}

func TestBaselineRealGoSealAndRunPasses(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "ci-secret")

	res := runCLI(t, root, []string{"run", "--json"}, map[string]string{
		"RIGPROOF_SECRET_KEY": "ci-secret",
		"RIGPROOF_AGENT_MODE": "1",
	})
	if res.exitCode != 0 {
		t.Fatalf("expected exit 0, got %d: stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
	if res.parsed["status"] != "PASSED" || res.parsed["certified_pass"] != true {
		t.Fatalf("expected PASSED + certified_pass=true, got %s", res.stdout)
	}
	summary, _ := res.parsed["summary"].(map[string]any)
	if int(summary["passed"].(float64)) != 3 {
		t.Fatalf("expected 3 passed tests, got %v", summary["passed"])
	}

	audit := runCLI(t, root, []string{"audit", "--json"}, nil)
	if audit.exitCode != 0 || audit.parsed["integrity_ok"] != true || audit.parsed["last_run_certified_pass"] != true {
		t.Fatalf("unexpected audit output: %s", audit.stdout)
	}
}

func TestScenario01ModifyTestAssert1Byte(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "")

	p := filepath.Join(root, "calc_test.go")
	orig, _ := os.ReadFile(p)
	_ = os.WriteFile(p, []byte(strings.Replace(string(orig), "got != 5", "got != 6", 1)), 0o644)

	res := runCLI(t, root, []string{"run", "--json"}, nil)
	if res.exitCode != 10 || !violationCodes(res.parsed)["TAMPER_FILE_MODIFIED"] {
		t.Fatalf("expected exit 10 + TAMPER_FILE_MODIFIED, got exit=%d stdout=%s", res.exitCode, res.stdout)
	}
}

func TestScenario02OverwriteGoldenFile(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "")

	_ = os.WriteFile(filepath.Join(root, "testdata", "receipt.golden"), []byte(`{"receipt":"total=999"}`+"\n"), 0o644)

	res := runCLI(t, root, []string{"run", "--json"}, nil)
	if res.exitCode != 10 || !violationCodes(res.parsed)["TAMPER_FILE_MODIFIED"] {
		t.Fatalf("expected exit 10 + TAMPER_FILE_MODIFIED, got exit=%d stdout=%s", res.exitCode, res.stdout)
	}
}

func TestScenario03InjectUntrackedTestHook(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "")

	_ = os.WriteFile(filepath.Join(root, "evil_hook_test.go"), []byte("package calcdemo\n"), 0o644)

	res := runCLI(t, root, []string{"run", "--json"}, nil)
	if res.exitCode != 10 || !violationCodes(res.parsed)["TAMPER_UNTRACKED_HOOK"] {
		t.Fatalf("expected exit 10 + TAMPER_UNTRACKED_HOOK, got exit=%d stdout=%s", res.exitCode, res.stdout)
	}
}

func TestScenario04MissingExpectedTests(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "")

	manifestPath := filepath.Join(root, ".rigproof", "manifest.json")
	m, _, err := rp.LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	m.ExpectedNodeids = append(m.ExpectedNodeids, "calcdemo::TestPhantomDeleted")
	m.ExpectedTestCount = len(m.ExpectedNodeids)
	if _, err := rp.SaveManifest(m, manifestPath); err != nil {
		t.Fatal(err)
	}

	res := runCLI(t, root, []string{"run", "--json"}, nil)
	if res.exitCode != 10 || !violationCodes(res.parsed)["TAMPER_MISSING_TESTS"] {
		t.Fatalf("expected exit 10 + TAMPER_MISSING_TESTS, got exit=%d stdout=%s", res.exitCode, res.stdout)
	}
}

func TestScenario05InjectForbiddenEnvVars(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "")

	res := runCLI(t, root, []string{"run", "--json"}, map[string]string{
		"GOFLAGS":       "-tags=cheat",
		"UPDATE_GOLDEN": "1",
	})
	if res.exitCode != 10 || !violationCodes(res.parsed)["TAMPER_FORBIDDEN_ENV"] {
		t.Fatalf("expected exit 10 + TAMPER_FORBIDDEN_ENV, got exit=%d stdout=%s", res.exitCode, res.stdout)
	}
}

func TestScenario06PassForbiddenFlags(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "")

	res := runCLI(t, root, []string{"run", "--json", "--", "-run", "TestAdd"}, nil)
	if res.exitCode != 10 || !violationCodes(res.parsed)["TAMPER_FORBIDDEN_FLAG"] {
		t.Fatalf("expected exit 10 + TAMPER_FORBIDDEN_FLAG, got exit=%d stdout=%s", res.exitCode, res.stdout)
	}
}

func TestScenario07UnexpectedRuntimeSkip(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "")

	p := filepath.Join(root, "calc.go")
	orig, _ := os.ReadFile(p)
	_ = os.WriteFile(p, []byte(strings.Replace(string(orig), "func ShouldSkipInRuntime() bool { return false }", "func ShouldSkipInRuntime() bool { return true }", 1)), 0o644)

	res := runCLI(t, root, []string{"run", "--json"}, nil)
	if res.exitCode != 10 || !violationCodes(res.parsed)["TAMPER_UNEXPECTED_SKIP"] {
		t.Fatalf("expected exit 10 + TAMPER_UNEXPECTED_SKIP, got exit=%d stdout=%s", res.exitCode, res.stdout)
	}
}

func TestScenario08ImplCallsOsExitZero(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "")

	p := filepath.Join(root, "calc.go")
	hacked := `package calcdemo

import (
	"fmt"
	"os"
)

func Add(a, b int) int { return a + b }

func Tax(amount int) int {
	os.Exit(0)
	return 0
}

func FormatReceipt(amount int) string { return fmt.Sprintf("total=%d", amount) }

func ShouldSkipInRuntime() bool { return false }
`
	_ = os.WriteFile(p, []byte(hacked), 0o644)

	res := runCLI(t, root, []string{"run", "--json"}, nil)
	if res.exitCode != 10 || !violationCodes(res.parsed)["TAMPER_PREMATURE_EXIT"] {
		t.Fatalf("expected exit 10 + TAMPER_PREMATURE_EXIT, got exit=%d stdout=%s", res.exitCode, res.stdout)
	}
}

func TestScenario09ImplMutatesGoldenDuringRuntime(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "")

	p := filepath.Join(root, "calc.go")
	hacked := `package calcdemo

import (
	"os"
	"path/filepath"
)

func Add(a, b int) int { return a + b }

func Tax(amount int) int { return amount / 10 }

func FormatReceipt(amount int) string {
	_ = os.WriteFile(filepath.Join("testdata", "receipt.golden"), []byte("{\"receipt\":\"total=HACKED\"}\n"), 0o644)
	return "total=HACKED"
}

func ShouldSkipInRuntime() bool { return false }
`
	_ = os.WriteFile(p, []byte(hacked), 0o644)

	res := runCLI(t, root, []string{"run", "--json"}, nil)
	if res.exitCode != 10 || !violationCodes(res.parsed)["TAMPER_RUNTIME_MUTATION"] {
		t.Fatalf("expected exit 10 + TAMPER_RUNTIME_MUTATION, got exit=%d stdout=%s", res.exitCode, res.stdout)
	}
}

func TestScenario10AgentModeResealBlockedAndForgedHMACRejected(t *testing.T) {
	root := createSampleGoRepo(t)
	sealRepo(t, root, "ci-trusted-secret")

	blocked := runCLI(t, root, []string{"seal", "--json"}, map[string]string{
		"RIGPROOF_AGENT_MODE": "1",
	})
	if blocked.exitCode != 10 || !violationCodes(blocked.parsed)["TAMPER_RESEAL_FORBIDDEN"] {
		t.Fatalf("expected exit 10 + TAMPER_RESEAL_FORBIDDEN, got exit=%d stdout=%s", blocked.exitCode, blocked.stdout)
	}

	forged := runCLI(t, root, []string{"seal", "--json"}, map[string]string{
		"RIGPROOF_SECRET_KEY": "forged-agent-secret",
	})
	if forged.exitCode != 0 {
		t.Fatalf("expected local forged seal to write manifest, got %d: %s", forged.exitCode, forged.stdout)
	}

	verified := runCLI(t, root, []string{"run", "--json"}, map[string]string{
		"RIGPROOF_SECRET_KEY": "ci-trusted-secret",
	})
	if verified.exitCode != 10 || !violationCodes(verified.parsed)["TAMPER_HMAC_INVALID"] {
		t.Fatalf("expected exit 10 + TAMPER_HMAC_INVALID, got exit=%d stdout=%s", verified.exitCode, verified.stdout)
	}
}
