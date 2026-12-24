package rigproof

import (
	"encoding/json"
	"os"
	"path/filepath"
)

type Config struct {
	ManifestPath          string   `json:"manifest_path"`
	ProtectedPatterns     []string `json:"protected_patterns"`
	ExtraProtectedPatterns []string `json:"extra_protected_patterns"`
	ExcludePatterns       []string `json:"exclude_patterns"`
	MaxChars              int      `json:"max_chars"`
}

func DefaultProtectedPatterns() []string {
	return []string{
		"**/*_test.go",
		"**/testdata/**",
		"**/__snapshots__/**",
		"go.mod",
		"go.sum",
	}
}

func DefaultExcludePatterns() []string {
	return []string{
		".git/**",
		"vendor/**",
		".rigproof/**",
	}
}

func DefaultConfig() Config {
	return Config{
		ManifestPath:      ".rigproof/manifest.json",
		ProtectedPatterns: DefaultProtectedPatterns(),
		ExcludePatterns:   DefaultExcludePatterns(),
		MaxChars:          4000,
	}
}

func (c Config) AllProtectedPatterns() []string {
	seen := make(map[string]struct{})
	var out []string
	for _, p := range append(append([]string{}, c.ProtectedPatterns...), c.ExtraProtectedPatterns...) {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

func LoadConfig(projectRoot string) Config {
	cfg := DefaultConfig()
	raw, err := os.ReadFile(filepath.Join(projectRoot, ".rigproof", "config.json"))
	if err != nil {
		return cfg
	}
	var parsed Config
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return cfg
	}
	if parsed.ManifestPath != "" {
		cfg.ManifestPath = parsed.ManifestPath
	}
	if len(parsed.ProtectedPatterns) > 0 {
		cfg.ProtectedPatterns = parsed.ProtectedPatterns
	}
	if len(parsed.ExtraProtectedPatterns) > 0 {
		cfg.ExtraProtectedPatterns = parsed.ExtraProtectedPatterns
	}
	if len(parsed.ExcludePatterns) > 0 {
		cfg.ExcludePatterns = parsed.ExcludePatterns
	}
	if parsed.MaxChars > 0 {
		cfg.MaxChars = parsed.MaxChars
	}
	return cfg
}
