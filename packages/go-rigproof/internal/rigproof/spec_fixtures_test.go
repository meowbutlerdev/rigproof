package rigproof_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	rp "github.com/meowbutlerdev/rigproof/packages/go-rigproof/internal/rigproof"
)

func fixturesDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to determine caller path")
	}
	// internal/rigproof/spec_fixtures_test.go -> repo root -> spec/fixtures
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "spec", "fixtures")
}

func TestSpecFixtureManifestHMACAndCanonicalJSON(t *testing.T) {
	dir := fixturesDir(t)
	samplePath := filepath.Join(dir, "manifest.sample.json")
	expectedRaw, err := os.ReadFile(filepath.Join(dir, "manifest.expected.json"))
	if err != nil {
		t.Fatalf("read manifest.expected.json: %v", err)
	}
	var expected map[string]string
	if err := json.Unmarshal(expectedRaw, &expected); err != nil {
		t.Fatalf("parse manifest.expected.json: %v", err)
	}

	manifest, manifestFileSHA, err := rp.LoadManifest(samplePath)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	payload, err := rp.CanonicalManifestPayload(manifest)
	if err != nil {
		t.Fatalf("CanonicalManifestPayload: %v", err)
	}
	if string(payload) != expected["canonical_payload_utf8"] {
		t.Fatalf("canonical payload mismatch:\ngot:  %s\nwant: %s", string(payload), expected["canonical_payload_utf8"])
	}
	if manifestFileSHA != expected["expected_manifest_file_sha256"] {
		t.Fatalf("manifest file sha256 mismatch: got %s want %s", manifestFileSHA, expected["expected_manifest_file_sha256"])
	}

	key := []byte(expected["secret_key_utf8"])
	computedHMAC, err := rp.ComputeManifestHMAC(manifest, key)
	if err != nil {
		t.Fatalf("ComputeManifestHMAC: %v", err)
	}
	if computedHMAC != expected["expected_hmac_sha256"] {
		t.Fatalf("hmac mismatch: got %s want %s", computedHMAC, expected["expected_hmac_sha256"])
	}
	if !rp.VerifyManifestHMAC(manifest, key) {
		t.Fatal("VerifyManifestHMAC returned false for valid key")
	}
	if rp.VerifyManifestHMAC(manifest, []byte("wrong-key")) {
		t.Fatal("VerifyManifestHMAC returned true for wrong key")
	}
}

func TestSpecFixtureAuditEventHashChainAndSummary(t *testing.T) {
	eventsDir := filepath.Join(fixturesDir(t), "events")
	entries, err := os.ReadDir(eventsDir)
	if err != nil {
		t.Fatalf("read events dir: %v", err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
			files = append(files, filepath.Join(eventsDir, e.Name()))
		}
	}
	if len(files) < 2 {
		t.Fatalf("expected >= 2 fixture event files, got %d", len(files))
	}

	tmp := t.TempDir()
	targetEvents := filepath.Join(tmp, ".rigproof", "events")
	if err := os.MkdirAll(targetEvents, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if err := os.WriteFile(filepath.Join(targetEvents, filepath.Base(f)), raw, 0o644); err != nil {
			t.Fatalf("copy %s: %v", f, err)
		}
	}

	summary := rp.SummarizeAudit(tmp, 20)
	if !summary.IntegrityOK {
		t.Fatalf("expected IntegrityOK=true, corrupted=%v", summary.CorruptedFiles)
	}
	if len(summary.CorruptedFiles) != 0 {
		t.Fatalf("expected 0 corrupted files, got %v", summary.CorruptedFiles)
	}
	if summary.TotalEvents != len(files) {
		t.Fatalf("expected TotalEvents=%d, got %d", len(files), summary.TotalEvents)
	}
	if !summary.LastRunCertifiedPass {
		t.Fatal("expected LastRunCertifiedPass=true")
	}
}
