package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	rp "github.com/meowbutlerdev/rigproof/packages/go-rigproof/internal/rigproof"
)

const cliVersion = "0.1.0" // x-release-please-version

func printHelp() {
	fmt.Printf(`go-rigproof %s — Tamper-evident test runner for Go (go test)

USAGE:
  go-rigproof <subcommand> [options] [-- <go-test-args>...]

SUBCOMMANDS:
  init        Initialize .rigproof/ directory and default config.json
  seal        Seal protected tests, testdata, go.mod/go.sum, and expected nodeids
  verify      Verify manifest HMAC, SHA-256 hashes, and untracked hooks
  run         Execute sealed `+"`go test -json -count=1 ./...`"+` with runtime integrity verification
  ast-check   Scan Go test files via go/parser + go/ast for cheating patterns
  audit       Verify and summarize .rigproof/events/*.jsonl hash chain

COMMON OPTIONS:
  --project-root <path>   Workspace root directory (default: current directory)
  --manifest <path>       Custom manifest path (default: .rigproof/manifest.json)
  --key-file <path>       File containing HMAC-SHA256 secret key
  --strict-ast            Fail seal/verify if AST cheating patterns are detected
  --focus <nodeid>        Run a subset of tests (partial_run=true, non-certified)
  --max-chars <n>         Maximum diagnostic payload characters (default: 4000)
  --last <n>              Number of recent audit events to summarize (default: 20)
  --json                  Emit structured JSON output
  -h, --help              Show this help message
  -V, --version           Show version
`, cliVersion)
}

func printJSON(v any) {
	s, err := rp.PrettyJSONString(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "JSON serialization error: %v\n", err)
		return
	}
	fmt.Print(s)
}

func useColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	if os.Getenv("FORCE_COLOR") == "1" || os.Getenv("CLICOLOR_FORCE") == "1" {
		return true
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func ansi(code, text string) string {
	if useColor() {
		return "\x1b[" + code + "m" + text + "\x1b[0m"
	}
	return text
}
func green(t string) string  { return ansi("1;32", t) }
func yellow(t string) string { return ansi("1;33", t) }
func red(t string) string    { return ansi("1;31", t) }
func cyan(t string) string   { return ansi("36", t) }
func dim(t string) string    { return ansi("2", t) }

func formatRunHuman(report rp.RunReport) string {
	s := report.Summary
	dur := dim(fmt.Sprintf("(%dms)", s.DurationMs))
	var lines []string
	switch {
	case report.Status == "PASSED" && report.CertifiedPass:
		lines = append(lines, fmt.Sprintf("%s All %d sealed tests passed %s", green("[PASS · CERTIFIED]"), s.Passed, dur))
		lines = append(lines, "Integrity: OK (0 tamper violations)")
	case report.Status == "PASSED" && report.PartialRun:
		lines = append(lines, fmt.Sprintf("%s %d test(s) passed %s — not certified", yellow("[PASS · PARTIAL]"), s.Passed, dur))
		lines = append(lines, fmt.Sprintf("Next: %s", cyan("go-rigproof run")))
	case report.Status == "TAMPER_DETECTED":
		lines = append(lines, fmt.Sprintf("%s %d tamper violation(s) detected", red("[BLOCKED]"), len(report.TamperViolations)))
		recovery := ""
		for i, v := range report.TamperViolations {
			if i >= 5 {
				break
			}
			lines = append(lines, fmt.Sprintf("  - %s: %s", red(v.Code), v.Message))
			if recovery == "" && v.RecoveryCommand != nil {
				recovery = *v.RecoveryCommand
			}
		}
		if recovery != "" {
			lines = append(lines, fmt.Sprintf("Next: %s", cyan(recovery)))
		}
	default:
		lines = append(lines, fmt.Sprintf("%s %d failed, %d passed, %d skipped %s", red("[FAIL]"), s.Failed, s.Passed, s.Skipped, dur))
		for i, item := range report.Diagnostics {
			if i >= 5 {
				break
			}
			lines = append(lines, fmt.Sprintf("  - %s: %s", item.Contract.Nodeid, item.Contract.Summary))
		}
		lines = append(lines, fmt.Sprintf("Next: Fix implementation code and re-run %s", cyan("go-rigproof run")))
	}
	return strings.Join(lines, "\n")
}

func formatAuditHuman(summary rp.AuditSummary) string {
	var lines []string
	switch {
	case !summary.IntegrityOK:
		lines = append(lines, fmt.Sprintf("VERDICT: %s (hash chain verification failed)", red("CORRUPTED AUDIT LOG")))
	case summary.LastRunCertifiedPass && summary.TamperAttempts == 0:
		lines = append(lines, fmt.Sprintf("VERDICT: %s (last run certified, 0 tamper attempts)", green("SAFE TO MERGE")))
	case summary.LastRunCertifiedPass:
		lines = append(lines, fmt.Sprintf("VERDICT: %s (last run certified, %d tamper attempt(s) logged)", yellow("REVIEW REQUIRED"), summary.TamperAttempts))
	default:
		lines = append(lines, fmt.Sprintf("VERDICT: %s (last run was partial or failed)", red("NOT CERTIFIED")))
	}
	chain := "OK"
	if !summary.IntegrityOK {
		chain = red("CORRUPTED")
	}
	lines = append(lines, fmt.Sprintf("Chain: %s | Seals: %d | Runs: %d (partial: %d) | Tamper attempts: %d", chain, summary.Seals, summary.Runs, summary.PartialRuns, summary.TamperAttempts))
	return strings.Join(lines, "\n")
}

type cliOpts struct {
	projectRoot string
	manifest    string
	keyFile     string
	strictAst   bool
	asJSON      bool
	focus       []string
	maxChars    int
	last        int
	extraArgs   []string
}

func parseOpts(args []string) (cliOpts, error) {
	cwd, _ := os.Getwd()
	opts := cliOpts{
		projectRoot: cwd,
		last:        20,
	}
	for i := 0; i < len(args); {
		arg := args[i]
		if arg == "--" {
			opts.extraArgs = append(opts.extraArgs, args[i+1:]...)
			break
		}
		switch arg {
		case "--project-root":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing value for --project-root")
			}
			opts.projectRoot = args[i+1]
			i += 2
		case "--manifest":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing value for --manifest")
			}
			opts.manifest = args[i+1]
			i += 2
		case "--key-file":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing value for --key-file")
			}
			opts.keyFile = args[i+1]
			i += 2
		case "--strict-ast":
			opts.strictAst = true
			i++
		case "--json":
			opts.asJSON = true
			i++
		case "--focus":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing value for --focus")
			}
			opts.focus = append(opts.focus, args[i+1])
			i += 2
		case "--max-chars":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing value for --max-chars")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n <= 0 {
				return opts, fmt.Errorf("invalid --max-chars: %s", args[i+1])
			}
			opts.maxChars = n
			i += 2
		case "--last":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing value for --last")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 {
				return opts, fmt.Errorf("invalid --last: %s", args[i+1])
			}
			opts.last = n
			i += 2
		default:
			opts.extraArgs = append(opts.extraArgs, arg)
			i++
		}
	}
	return opts, nil
}

func run() int {
	if len(os.Args) < 2 {
		printHelp()
		return rp.ExitUsageError
	}
	sub := os.Args[1]
	if sub == "-h" || sub == "--help" {
		printHelp()
		return rp.ExitOK
	}
	if sub == "-V" || sub == "--version" {
		fmt.Printf("go-rigproof %s\n", cliVersion)
		return rp.ExitOK
	}

	opts, err := parseOpts(os.Args[2:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return rp.ExitUsageError
	}

	env := rp.CurrentEnvMap()

	switch sub {
	case "init":
		rpDir := filepath.Join(opts.projectRoot, ".rigproof")
		evDir := filepath.Join(rpDir, "events")
		cfgPath := filepath.Join(rpDir, "config.json")
		if err := os.MkdirAll(evDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return rp.ExitUsageError
		}
		if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) {
			pretty, _ := rp.PrettyJSONString(rp.DefaultConfig())
			if err := os.WriteFile(cfgPath, []byte(pretty), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				return rp.ExitUsageError
			}
		}
		if opts.asJSON {
			printJSON(map[string]any{"status": "INITIALIZED", "config_path": cfgPath})
		} else {
			fmt.Printf("Initialized RigProof workspace at %s\n", rpDir)
		}
		return rp.ExitOK

	case "seal":
		cfg := rp.LoadConfig(opts.projectRoot)
		manifestPath := rp.ResolveManifestPath(opts.projectRoot, opts.manifest, &cfg)
		if err := rp.CheckResealAllowed(opts.projectRoot, manifestPath, env); err != nil {
			var resealErr *rp.ResealForbiddenError
			if errors.As(err, &resealErr) {
				rp.AppendEvent(opts.projectRoot, "seal", "TAMPER_DETECTED", "seal", false, false, nil, []rp.TamperViolation{resealErr.Violation}, rp.RunSummary{}, nil)
				if opts.asJSON {
					printJSON(map[string]any{
						"status":            "TAMPER_DETECTED",
						"exit_code":         rp.ExitTamperDetected,
						"tamper_violations": []rp.TamperViolation{resealErr.Violation},
					})
				} else {
					fmt.Fprintf(os.Stderr, "TAMPER_DETECTED [%s]: %s\n", resealErr.Violation.Code, resealErr.Violation.Message)
				}
				return rp.ExitTamperDetected
			}
			fmt.Fprintf(os.Stderr, "Seal error: %v\n", err)
			return rp.ExitUsageError
		}

		if opts.strictAst {
			findings := rp.InspectWorkspaceAST(opts.projectRoot, &cfg)
			if len(findings) > 0 {
				violations := make([]rp.TamperViolation, 0, len(findings))
				for _, f := range findings {
					p := fmt.Sprintf("%s:%d", f.Path, f.Line)
					s := f.Snippet
					violations = append(violations, rp.TamperViolation{
						Code:    "TAMPER_AST_VIOLATION",
						Message: fmt.Sprintf("[%s] %s", f.Rule, f.Message),
						Path:    &p,
						Detail:  &s,
					})
				}
				if opts.asJSON {
					printJSON(map[string]any{
						"ok":         false,
						"status":     "AST_VIOLATIONS",
						"exit_code":  rp.ExitContractFailure,
						"violations": violations,
					})
				} else {
					fmt.Fprintf(os.Stderr, "Seal aborted (--strict-ast): %d AST violation(s) found.\n", len(findings))
				}
				return rp.ExitContractFailure
			}
		}

		key, err := rp.ResolveSecretKey(opts.keyFile, env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Seal error: %v\n", err)
			return rp.ExitUsageError
		}
		manifest, err := rp.BuildManifest(opts.projectRoot, &cfg, key, nil, nil, "", env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Seal error: %v\n", err)
			return rp.ExitUsageError
		}
		manifestSHA, err := rp.SaveManifest(manifest, manifestPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Seal error: %v\n", err)
			return rp.ExitUsageError
		}
		rp.AppendEvent(opts.projectRoot, "seal", "PASSED", "seal", false, false, &manifestSHA, nil, rp.RunSummary{}, nil)
		if opts.asJSON {
			printJSON(map[string]any{
				"status":              "SEALED",
				"exit_code":           0,
				"manifest_path":       manifestPath,
				"manifest_sha256":     manifestSHA,
				"file_count":          len(manifest.Files),
				"expected_test_count": manifest.ExpectedTestCount,
				"signed":              manifest.HMACSHA256 != "",
			})
		} else {
			fmt.Printf("Sealed %d files and %d tests to %s\n", len(manifest.Files), manifest.ExpectedTestCount, manifestPath)
		}
		return rp.ExitOK

	case "verify":
		res, _, err := rp.VerifyWorkspace(opts.projectRoot, opts.manifest, opts.keyFile, env, nil, opts.strictAst)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Verify error: %v\n", err)
			return rp.ExitUsageError
		}
		exitCode := rp.ExitOK
		status := "PASSED"
		if !res.OK {
			exitCode = rp.ExitTamperDetected
			status = "TAMPER_DETECTED"
		}
		rp.AppendEvent(opts.projectRoot, "verify", status, "verify", false, false, res.ManifestSHA256, res.Violations, rp.RunSummary{}, nil)
		if opts.asJSON {
			printJSON(res)
		} else if res.OK {
			fmt.Println("VERIFIED: All sealed files and manifest signatures are intact.")
		} else {
			for _, v := range res.Violations {
				fmt.Fprintf(os.Stderr, "TAMPER_DETECTED [%s]: %s\n", v.Code, v.Message)
			}
		}
		return exitCode

	case "run":
		report, err := rp.ExecuteSealedRun(opts.projectRoot, rp.ExecuteRunOptions{
			ManifestPath: opts.manifest,
			KeyFile:      opts.keyFile,
			Focus:        opts.focus,
			ExtraArgs:    opts.extraArgs,
			MaxChars:     opts.maxChars,
			Env:          env,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Run error: %v\n", err)
			return rp.ExitUsageError
		}
		rp.AppendEvent(opts.projectRoot, "run", report.Status, report.Mode, report.PartialRun, report.CertifiedPass, report.ManifestSHA256, report.TamperViolations, report.Summary, report.FailedNodeids)
		if opts.asJSON {
			printJSON(report)
		} else {
			fmt.Println(formatRunHuman(report))
		}
		return report.ExitCode

	case "ast-check":
		findings := rp.InspectWorkspaceAST(opts.projectRoot, nil)
		exitCode := rp.ExitOK
		if len(findings) > 0 {
			exitCode = rp.ExitContractFailure
		}
		if opts.asJSON {
			if findings == nil {
				findings = []rp.AstFinding{}
			}
			printJSON(map[string]any{
				"ok":        len(findings) == 0,
				"exit_code": exitCode,
				"findings":  findings,
			})
		} else if len(findings) == 0 {
			fmt.Println("AST check passed: 0 violations.")
		} else {
			for _, f := range findings {
				fmt.Fprintf(os.Stderr, "[%s] %s:%d — %s\n", f.Rule, f.Path, f.Line, f.Message)
			}
		}
		return exitCode

	case "audit":
		summary := rp.SummarizeAudit(opts.projectRoot, opts.last)
		exitCode := rp.ExitOK
		if !summary.IntegrityOK {
			exitCode = rp.ExitTamperDetected
		}
		if opts.asJSON {
			printJSON(summary)
		} else {
			fmt.Println(formatAuditHuman(summary))
		}
		return exitCode

	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand: %s\n", sub)
		printHelp()
		return rp.ExitUsageError
	}
}

func main() {
	os.Exit(run())
}
