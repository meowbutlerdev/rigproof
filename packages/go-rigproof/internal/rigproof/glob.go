package rigproof

import (
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

var prunedDirs = map[string]struct{}{
	".git":      {},
	"vendor":    {},
	".rigproof": {},
}

// MatchGlob supports `*` (non-slash), `**/` (zero or more dirs), `**`, and `?`.
func MatchGlob(relPosix, pattern string) bool {
	text := strings.TrimPrefix(filepath.ToSlash(relPosix), "./")
	pat := strings.TrimPrefix(filepath.ToSlash(pattern), "./")
	return globMatchBytes([]byte(text), []byte(pat))
}

func globMatchBytes(text, pat []byte) bool {
	if len(pat) == 0 {
		return len(text) == 0
	}
	if len(pat) >= 3 && pat[0] == '*' && pat[1] == '*' && pat[2] == '/' {
		rest := pat[3:]
		if globMatchBytes(text, rest) {
			return true
		}
		for i := 0; i < len(text); i++ {
			if text[i] == '/' && globMatchBytes(text[i+1:], rest) {
				return true
			}
		}
		return false
	}
	if len(pat) >= 2 && pat[0] == '*' && pat[1] == '*' {
		rest := pat[2:]
		for i := 0; i <= len(text); i++ {
			if globMatchBytes(text[i:], rest) {
				return true
			}
		}
		return false
	}
	if pat[0] == '*' {
		rest := pat[1:]
		for i := 0; i <= len(text); i++ {
			if i > 0 && text[i-1] == '/' {
				break
			}
			if globMatchBytes(text[i:], rest) {
				return true
			}
		}
		return false
	}
	if pat[0] == '?' {
		if len(text) == 0 || text[0] == '/' {
			return false
		}
		return globMatchBytes(text[1:], pat[1:])
	}
	if len(text) > 0 && text[0] == pat[0] {
		return globMatchBytes(text[1:], pat[1:])
	}
	return false
}

type WorkspaceFile struct {
	Rel string
	Abs string
}

func WalkWorkspaceFiles(projectRoot string, excludePatterns []string) ([]WorkspaceFile, error) {
	rootAbs, err := filepath.Abs(projectRoot)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(rootAbs); err == nil {
		rootAbs = resolved
	}

	var files []WorkspaceFile
	err = filepath.WalkDir(rootAbs, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if path == rootAbs {
			return nil
		}
		rel, err := filepath.Rel(rootAbs, path)
		if err != nil {
			return nil
		}
		relPosix := filepath.ToSlash(rel)
		name := d.Name()

		if d.IsDir() {
			if _, ok := prunedDirs[name]; ok {
				return filepath.SkipDir
			}
			for _, p := range excludePatterns {
				if MatchGlob(relPosix, p) || MatchGlob(relPosix+"/x", p) {
					return filepath.SkipDir
				}
			}
			return nil
		}
		for _, p := range excludePatterns {
			if MatchGlob(relPosix, p) {
				return nil
			}
		}
		files = append(files, WorkspaceFile{Rel: relPosix, Abs: path})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Rel < files[j].Rel })
	return files, nil
}
