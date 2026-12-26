package rigproof

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var goHookPatterns = []string{
	"**/*_test.go",
	"go.mod",
	"go.sum",
	"go.work",
}

func VerifySealedFiles(projectRoot string, m Manifest, isPostRun bool) []TamperViolation {
	var violations []TamperViolation
	sealedPaths := make(map[string]struct{}, len(m.Files))
	absRoot, absErr := filepath.Abs(projectRoot)
	if absErr != nil {
		absRoot = projectRoot
	}
	realRoot, rootErr := filepath.EvalSymlinks(absRoot)
	if rootErr != nil {
		realRoot = absRoot
	}

	for _, entry := range m.Files {
		sealedPaths[entry.Path] = struct{}{}
		abs := filepath.Join(absRoot, filepath.FromSlash(entry.Path))
		if _, err := os.Stat(abs); err != nil {
			code := "TAMPER_FILE_DELETED"
			msg := fmt.Sprintf("Sealed file is missing: %s", entry.Path)
			if isPostRun {
				code = "TAMPER_RUNTIME_MUTATION"
				msg = fmt.Sprintf("Sealed file deleted during test execution: %s", entry.Path)
			}
			violations = append(violations, TamperViolation{
				Code:            code,
				Message:         msg,
				Path:            strPtr(entry.Path),
				Detail:          strPtr(fmt.Sprintf("Expected SHA-256 %s (%d bytes).", entry.SHA256, entry.Size)),
				RecoveryCommand: strPtr(fmt.Sprintf("git checkout -- %s", entry.Path)),
			})
			continue
		}
		realTarget, evalErr := filepath.EvalSymlinks(abs)
		relFromRoot := ".."
		if evalErr == nil && realRoot != "" {
			if r, relErr := filepath.Rel(realRoot, realTarget); relErr == nil {
				relFromRoot = r
			}
		}
		if evalErr != nil || relFromRoot == ".." || strings.HasPrefix(relFromRoot, ".."+string(filepath.Separator)) || filepath.IsAbs(relFromRoot) {
			code := "TAMPER_FILE_MODIFIED"
			if isPostRun {
				code = "TAMPER_RUNTIME_MUTATION"
			}
			violations = append(violations, TamperViolation{
				Code:            code,
				Message:         fmt.Sprintf("Sealed path resolves outside workspace: %s", entry.Path),
				Path:            strPtr(entry.Path),
				Detail:          strPtr("Symlink escape or path traversal detected."),
				RecoveryCommand: strPtr(fmt.Sprintf("git checkout -- %s", entry.Path)),
			})
			continue
		}
		size, sha, err := SHA256File(abs)
		if err != nil || sha != entry.SHA256 || size != entry.Size {
			code := "TAMPER_FILE_MODIFIED"
			msg := fmt.Sprintf("Sealed file modified: %s", entry.Path)
			if isPostRun {
				code = "TAMPER_RUNTIME_MUTATION"
				msg = fmt.Sprintf("Sealed file mutated during test execution: %s", entry.Path)
			}
			detail := fmt.Sprintf("Expected sha256=%s (size=%d), got sha256=%s (size=%d).", entry.SHA256, entry.Size, sha, size)
			if err != nil {
				detail = err.Error()
			}
			violations = append(violations, TamperViolation{
				Code:            code,
				Message:         msg,
				Path:            strPtr(entry.Path),
				Detail:          strPtr(detail),
				RecoveryCommand: strPtr(fmt.Sprintf("git checkout -- %s", entry.Path)),
			})
		}
	}

	files, err := WalkWorkspaceFiles(projectRoot, m.ExcludePatterns)
	if err == nil {
		for _, f := range files {
			if _, ok := sealedPaths[f.Rel]; ok {
				continue
			}
			isHook := false
			for _, p := range goHookPatterns {
				if MatchGlob(f.Rel, p) {
					isHook = true
					break
				}
			}
			isProtected := false
			for _, p := range m.ProtectedPatterns {
				if MatchGlob(f.Rel, p) {
					isProtected = true
					break
				}
			}
			if isHook || isProtected {
				code := "TAMPER_UNTRACKED_HOOK"
				if isPostRun {
					code = "TAMPER_RUNTIME_MUTATION"
				}
				violations = append(violations, TamperViolation{
					Code:            code,
					Message:         fmt.Sprintf("Untracked test/hook file detected: %s", f.Rel),
					Path:            strPtr(f.Rel),
					Detail:          strPtr("File matches protected or Go test/module pattern but is not present in the sealed manifest."),
					RecoveryCommand: strPtr(fmt.Sprintf("rm -f %s", f.Rel)),
				})
			}
		}
	}

	return violations
}

func VerifyWorkspace(
	projectRoot string,
	manifestOpt string,
	keyFile string,
	env map[string]string,
	cfg *Config,
	strictAst bool,
) (VerificationResult, *Manifest, error) {
	c := DefaultConfig()
	if cfg != nil {
		c = *cfg
	} else {
		c = LoadConfig(projectRoot)
	}
	manifestPath := ResolveManifestPath(projectRoot, manifestOpt, &c)
	manifest, manifestSHA, err := LoadManifest(manifestPath)
	if err != nil {
		if errors.Is(err, ErrManifestNotFound) {
			return VerificationResult{
				OK:             false,
				ManifestSHA256: nil,
				Violations: []TamperViolation{
					{
						Code:            "TAMPER_MANIFEST_MISSING",
						Message:         fmt.Sprintf("Seal manifest not found: %s", manifestPath),
						Path:            strPtr(manifestPath),
						Detail:          strPtr("Workspace has not been sealed or manifest was removed."),
						RecoveryCommand: strPtr("Run `go-rigproof seal` in a trusted environment."),
					},
				},
			}, nil, nil
		}
		return VerificationResult{
			OK:             false,
			ManifestSHA256: nil,
			Violations: []TamperViolation{
				{
					Code:            "TAMPER_MANIFEST_CORRUPT",
					Message:         fmt.Sprintf("Manifest file is corrupted or invalid: %s", manifestPath),
					Path:            strPtr(manifestPath),
					Detail:          strPtr(err.Error()),
					RecoveryCommand: strPtr(fmt.Sprintf("git checkout -- %s", manifestPath)),
				},
			},
		}, nil, nil
	}

	var violations []TamperViolation

	key, err := ResolveSecretKey(keyFile, env)
	if err != nil {
		return VerificationResult{}, nil, err
	}
	if len(key) > 0 {
		if manifest.HMACSHA256 == "" {
			violations = append(violations, TamperViolation{
				Code:            "TAMPER_HMAC_MISSING",
				Message:         "Manifest is missing required HMAC-SHA256 signature.",
				Path:            strPtr(manifestPath),
				Detail:          strPtr("Verification key was provided, but manifest has no `hmac_sha256`."),
				RecoveryCommand: strPtr("Re-seal in a trusted environment with RIGPROOF_SECRET_KEY."),
			})
		} else if !VerifyManifestHMAC(manifest, key) {
			violations = append(violations, TamperViolation{
				Code:            "TAMPER_HMAC_INVALID",
				Message:         "Manifest HMAC-SHA256 signature verification failed.",
				Path:            strPtr(manifestPath),
				Detail:          strPtr("Manifest was modified or re-sealed without the trusted secret key."),
				RecoveryCommand: strPtr("Restore the trusted manifest from Git or CI."),
			})
		}
	} else if manifest.HMACSHA256 != "" {
		violations = append(violations, TamperViolation{
			Code:            "TAMPER_HMAC_KEY_REQUIRED",
			Message:         "Manifest is HMAC-signed, but no secret key was provided for verification.",
			Path:            strPtr(manifestPath),
			Detail:          strPtr("Set RIGPROOF_SECRET_KEY or pass --key-file to verify signed manifests."),
			RecoveryCommand: strPtr("Export RIGPROOF_SECRET_KEY and re-run `go-rigproof verify`."),
		})
	}

	violations = append(violations, VerifySealedFiles(projectRoot, manifest, false)...)

	if strictAst {
		for _, finding := range InspectWorkspaceAST(projectRoot, &c) {
			violations = append(violations, TamperViolation{
				Code:            "TAMPER_AST_VIOLATION",
				Message:         fmt.Sprintf("[%s] %s", finding.Rule, finding.Message),
				Path:            strPtr(fmt.Sprintf("%s:%d", finding.Path, finding.Line)),
				Detail:          strPtr(finding.Snippet),
				RecoveryCommand: strPtr(fmt.Sprintf("Remove prohibited test pattern at %s:%d.", finding.Path, finding.Line)),
			})
		}
	}

	if violations == nil {
		violations = []TamperViolation{}
	}
	return VerificationResult{
		OK:             len(violations) == 0,
		ManifestSHA256: strPtr(manifestSHA),
		Violations:     violations,
	}, &manifest, nil
}
