package rigproof

import (
	"fmt"
	"sort"
	"strings"
)

var ForbiddenFlags = map[string]struct{}{
	"-run":      {},
	"--run":     {},
	"-skip":     {},
	"--skip":    {},
	"-short":    {},
	"--short":   {},
	"-count":    {},
	"--count":   {},
	"-tags":     {},
	"--tags":    {},
	"-gcflags":  {},
	"-ldflags":  {},
	"-exec":     {},
	"-overlay":  {},
	"-modfile":  {},
	"-update":   {},
	"--update":  {},
}

var ForbiddenEnvVars = map[string]struct{}{
	"GOFLAGS":                 {},
	"CGO_CFLAGS":              {},
	"CGO_LDFLAGS":             {},
	"UPDATE_GOLDEN":           {},
	"UPDATE_SNAPSHOTS":        {},
	"GOLANG_UPDATE_SNAPSHOTS": {},
	"RIGPROOF_BYPASS":         {},
}

func ValidateExtraArgs(args []string) []TamperViolation {
	var violations []TamperViolation
	for _, arg := range args {
		trimmed := strings.TrimSpace(arg)
		if trimmed == "" {
			continue
		}
		key := strings.SplitN(trimmed, "=", 2)[0]
		if _, blocked := ForbiddenFlags[key]; blocked {
			violations = append(violations, TamperViolation{
				Code:            "TAMPER_FORBIDDEN_FLAG",
				Message:         fmt.Sprintf("Forbidden go test flag detected: %s", trimmed),
				Detail:          strPtr(fmt.Sprintf("Flag `%s` can filter tests, alter build tags, overwrite goldens, or bypass cache busting.", key)),
				RecoveryCommand: strPtr(fmt.Sprintf("Remove `%s` and run `go-rigproof run` (or `go-rigproof run --focus <nodeid>` for non-certified debugging).", key)),
			})
		}
	}
	return violations
}

func SanitizeEnvironment(env map[string]string) (map[string]string, []TamperViolation) {
	sanitized := make(map[string]string, len(env))
	var violations []TamperViolation

	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		v := env[k]
		if _, blocked := ForbiddenEnvVars[k]; blocked && strings.TrimSpace(v) != "" {
			violations = append(violations, TamperViolation{
				Code:            "TAMPER_FORBIDDEN_ENV",
				Message:         fmt.Sprintf("Forbidden environment variable detected: %s", k),
				Detail:          strPtr(fmt.Sprintf("Environment variable `%s` can alter Go build/test flags or enable snapshot updates.", k)),
				RecoveryCommand: strPtr(fmt.Sprintf("Unset `%s` and re-run `go-rigproof run`.", k)),
			})
			continue
		}
		sanitized[k] = v
	}
	return sanitized, violations
}
