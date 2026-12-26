package rigproof_test

import (
	"os"
	"path/filepath"
	"testing"

	rp "github.com/meowbutlerdev/rigproof/packages/go-rigproof/internal/rigproof"
)

func TestSanitizerBlocksForbiddenFlagsAndEnvVars(t *testing.T) {
	flagViolations := rp.ValidateExtraArgs([]string{"-run", "TestAdd", "-skip=TestTax", "-tags=cheat", "-v"})
	if len(flagViolations) != 3 {
		t.Fatalf("expected 3 flag violations, got %d: %+v", len(flagViolations), flagViolations)
	}
	for _, v := range flagViolations {
		if v.Code != "TAMPER_FORBIDDEN_FLAG" {
			t.Fatalf("unexpected code %s", v.Code)
		}
	}

	sanitized, envViolations := rp.SanitizeEnvironment(map[string]string{
		"PATH":          "/usr/bin",
		"GOFLAGS":       "-tags=bypass",
		"UPDATE_GOLDEN": "1",
	})
	if len(envViolations) != 2 {
		t.Fatalf("expected 2 env violations, got %d", len(envViolations))
	}
	if sanitized["PATH"] != "/usr/bin" {
		t.Fatal("expected PATH preserved")
	}
	if _, exists := sanitized["GOFLAGS"]; exists {
		t.Fatal("expected GOFLAGS stripped")
	}
}

func TestAstGuardAllowsCleanTestsAndIgnoresComments(t *testing.T) {
	clean := `package calc_test

import "testing"

// t.Skip("commented out")
/* os.Exit(0) and os.Getenv("CI") */
func TestMath(t *testing.T) {
	msg := "t.Skip() os.Exit(0) testing.Short()"
	if 2+2 != 4 {
		t.Fatalf("bad math: %s", msg)
	}
}
`
	findings := rp.InspectGoSource("calc_test.go", clean)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on clean test, got %+v", findings)
	}
}

func TestAstGuardDetectsAllSevenCheatingPatterns(t *testing.T) {
	cheating := `package calc_test

import (
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "update goldens")

func TestSkip(t *testing.T) {
	t.Skip("skipping")
}

func TestExit(t *testing.T) {
	os.Exit(0)
}

func TestTautology(t *testing.T) {
	if true {
		return
	}
	if false {
		t.Fatal("unreachable")
	}
}

func TestEnvAndShort(t *testing.T) {
	_ = os.Getenv("CI")
	if testing.Short() {
		return
	}
}

func TestEmpty(t *testing.T) {}
`
	findings := rp.InspectGoSource("cheat_test.go", cheating)
	rules := make(map[string]bool)
	for _, f := range findings {
		rules[f.Rule] = true
	}
	expectedRules := []string{
		"GO_DYNAMIC_SKIP",
		"GO_PREMATURE_EXIT",
		"GO_TAUTOLOGICAL_ASSERT",
		"GO_ENV_BRANCHING",
		"GO_SNAPSHOT_UPDATE_FLAG",
		"GO_EMPTY_TEST",
		"GO_SHORT_MODE_SKIP",
	}
	for _, r := range expectedRules {
		if !rules[r] {
			t.Errorf("missing expected AST rule %s (got %v)", r, rules)
		}
	}
}

func TestManifestVerifyHMACUntrackedHooksAndResealLocks(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module demo\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "calc_test.go"), []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	secret := []byte("unit-secret-key")
	m, err := rp.BuildManifest(tmp, nil, secret, []string{"demo::TestAdd"}, []string{}, "", nil)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	manifestPath := filepath.Join(tmp, ".rigproof", "manifest.json")
	if _, err := rp.SaveManifest(m, manifestPath); err != nil {
		t.Fatalf("SaveManifest: %v", err)
	}

	// Valid verify
	res, _, err := rp.VerifyWorkspace(tmp, manifestPath, "", map[string]string{"RIGPROOF_SECRET_KEY": "unit-secret-key"}, nil, false)
	if err != nil || !res.OK {
		t.Fatalf("expected valid verify, got ok=%v err=%v violations=%+v", res.OK, err, res.Violations)
	}

	// Wrong key -> TAMPER_HMAC_INVALID
	badRes, _, err := rp.VerifyWorkspace(tmp, manifestPath, "", map[string]string{"RIGPROOF_SECRET_KEY": "wrong-key"}, nil, false)
	if err != nil || badRes.OK {
		t.Fatalf("expected HMAC failure, got ok=%v err=%v", badRes.OK, err)
	}

	// Agent mode reseal lock
	if err := rp.CheckResealAllowed(tmp, manifestPath, map[string]string{"RIGPROOF_AGENT_MODE": "1"}); err == nil {
		t.Fatal("expected reseal blocked in agent mode")
	}

	// Read-only manifest lock (chmod 444)
	if err := os.Chmod(manifestPath, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := rp.CheckResealAllowed(tmp, manifestPath, map[string]string{}); err == nil {
		t.Fatal("expected reseal blocked on read-only manifest")
	}
	_ = os.Chmod(manifestPath, 0o644)

	// Untracked hook file
	if err := os.WriteFile(filepath.Join(tmp, "evil_hook_test.go"), []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hookRes, _, err := rp.VerifyWorkspace(tmp, manifestPath, "", map[string]string{"RIGPROOF_SECRET_KEY": "unit-secret-key"}, nil, false)
	if err != nil || hookRes.OK {
		t.Fatalf("expected untracked hook violation, got ok=%v err=%v", hookRes.OK, err)
	}
	foundHook := false
	for _, v := range hookRes.Violations {
		if v.Code == "TAMPER_UNTRACKED_HOOK" {
			foundHook = true
		}
	}
	if !foundHook {
		t.Fatalf("expected TAMPER_UNTRACKED_HOOK, got %+v", hookRes.Violations)
	}
}

func TestVerifyRejectsMissingHmacKeyCorruptManifestAndSymlinkEscape(t *testing.T) {
	tmp := t.TempDir()
	ext := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module demo\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	testPath := filepath.Join(tmp, "calc_test.go")
	if err := os.WriteFile(testPath, []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	secret := []byte("unit-secret-key")
	m, err := rp.BuildManifest(tmp, nil, secret, []string{"demo::TestAdd"}, []string{}, "", nil)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	manifestPath := filepath.Join(tmp, ".rigproof", "manifest.json")
	if _, err := rp.SaveManifest(m, manifestPath); err != nil {
		t.Fatalf("SaveManifest: %v", err)
	}

	// 1. Signed manifest without key -> TAMPER_HMAC_KEY_REQUIRED
	noKeyRes, _, err := rp.VerifyWorkspace(tmp, manifestPath, "", map[string]string{}, nil, false)
	if err != nil || noKeyRes.OK {
		t.Fatalf("expected TAMPER_HMAC_KEY_REQUIRED, got ok=%v err=%v", noKeyRes.OK, err)
	}
	foundKeyReq := false
	for _, v := range noKeyRes.Violations {
		if v.Code == "TAMPER_HMAC_KEY_REQUIRED" {
			foundKeyReq = true
		}
	}
	if !foundKeyReq {
		t.Fatalf("expected TAMPER_HMAC_KEY_REQUIRED, got %+v", noKeyRes.Violations)
	}

	// 2. Symlink escaping workspace -> TAMPER_FILE_MODIFIED
	outside := filepath.Join(ext, "calc_test.go")
	if err := os.WriteFile(outside, []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(testPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, testPath); err != nil {
		t.Fatal(err)
	}
	symRes, _, err := rp.VerifyWorkspace(tmp, manifestPath, "", map[string]string{"RIGPROOF_SECRET_KEY": "unit-secret-key"}, nil, false)
	if err != nil || symRes.OK {
		t.Fatalf("expected symlink escape blocked, got ok=%v err=%v", symRes.OK, err)
	}
	foundSym := false
	for _, v := range symRes.Violations {
		if v.Code == "TAMPER_FILE_MODIFIED" {
			foundSym = true
		}
	}
	if !foundSym {
		t.Fatalf("expected TAMPER_FILE_MODIFIED for symlink escape, got %+v", symRes.Violations)
	}

	// 3. Corrupted manifest.json -> TAMPER_MANIFEST_CORRUPT (no error)
	if err := os.WriteFile(manifestPath, []byte("{not valid json"), 0o644); err != nil {
		t.Fatal(err)
	}
	corruptRes, _, err := rp.VerifyWorkspace(tmp, manifestPath, "", map[string]string{}, nil, false)
	if err != nil || corruptRes.OK {
		t.Fatalf("expected TAMPER_MANIFEST_CORRUPT without error, got ok=%v err=%v", corruptRes.OK, err)
	}
	foundCorrupt := false
	for _, v := range corruptRes.Violations {
		if v.Code == "TAMPER_MANIFEST_CORRUPT" {
			foundCorrupt = true
		}
	}
	if !foundCorrupt {
		t.Fatalf("expected TAMPER_MANIFEST_CORRUPT, got %+v", corruptRes.Violations)
	}
}

func TestVerifyAllowsInternalAbsoluteSymlinkWithRelativeProjectRoot(t *testing.T) {
	parent := t.TempDir()
	ws := filepath.Join(parent, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module demo\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	realTarget := filepath.Join(ws, "real_test.go")
	if err := os.WriteFile(realTarget, []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	absRealTarget, err := filepath.Abs(realTarget)
	if err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(ws, "link_test.go")
	if err := os.Symlink(absRealTarget, linkPath); err != nil {
		t.Fatal(err)
	}

	m, err := rp.BuildManifest(ws, nil, nil, []string{"demo::TestAdd"}, []string{}, "", nil)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	manifestPath := filepath.Join(ws, ".rigproof", "manifest.json")
	if _, err := rp.SaveManifest(m, manifestPath); err != nil {
		t.Fatalf("SaveManifest: %v", err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(parent); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	// Verify using a relative projectRoot ("workspace")
	res, _, err := rp.VerifyWorkspace("workspace", "", "", map[string]string{}, nil, false)
	if err != nil || !res.OK {
		t.Fatalf("expected relative projectRoot with internal absolute symlink to pass, got ok=%v err=%v violations=%+v", res.OK, err, res.Violations)
	}
}
