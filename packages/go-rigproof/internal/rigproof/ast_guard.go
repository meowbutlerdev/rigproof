package rigproof

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
)

// InspectGoSource parses a Go test file using the standard `go/parser` + `go/ast`
// (zero false positives on comments or string literals) and reports cheating patterns.
func InspectGoSource(relPath, source string) []AstFinding {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, source, 0)
	if err != nil {
		return nil
	}

	lines := strings.Split(source, "\n")
	snippetAt := func(pos token.Pos) (int, string) {
		line := fset.Position(pos).Line
		if line >= 1 && line <= len(lines) {
			return line, strings.TrimSpace(lines[line-1])
		}
		return line, ""
	}

	var findings []AstFinding

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		if strings.HasPrefix(fn.Name.Name, "Test") && len(fn.Body.List) == 0 {
			line, snip := snippetAt(fn.Pos())
			findings = append(findings, AstFinding{
				Path:    relPath,
				Line:    line,
				Rule:    "GO_EMPTY_TEST",
				Message: "Empty test function without assertions detected.",
				Snippet: snip,
			})
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			recv := ""
			if id, ok := sel.X.(*ast.Ident); ok {
				recv = id.Name
			}
			method := sel.Sel.Name

			switch {
			case method == "Skip" || method == "Skipf" || method == "SkipNow":
				line, snip := snippetAt(node.Pos())
				findings = append(findings, AstFinding{
					Path:    relPath,
					Line:    line,
					Rule:    "GO_DYNAMIC_SKIP",
					Message: "Dynamic test skipping (t.Skip/Skipf/SkipNow) detected.",
					Snippet: snip,
				})
			case (recv == "os" || recv == "syscall") && method == "Exit":
				line, snip := snippetAt(node.Pos())
				findings = append(findings, AstFinding{
					Path:    relPath,
					Line:    line,
					Rule:    "GO_PREMATURE_EXIT",
					Message: "Direct process exit (os.Exit / syscall.Exit) detected in test file.",
					Snippet: snip,
				})
			case recv == "os" && (method == "Getenv" || method == "LookupEnv"):
				line, snip := snippetAt(node.Pos())
				findings = append(findings, AstFinding{
					Path:    relPath,
					Line:    line,
					Rule:    "GO_ENV_BRANCHING",
					Message: "Environment variable branching (os.Getenv / os.LookupEnv) detected in test file.",
					Snippet: snip,
				})
			case recv == "testing" && method == "Short":
				line, snip := snippetAt(node.Pos())
				findings = append(findings, AstFinding{
					Path:    relPath,
					Line:    line,
					Rule:    "GO_SHORT_MODE_SKIP",
					Message: "testing.Short() conditional skip detected in test file.",
					Snippet: snip,
				})
			case recv == "flag" && (method == "Bool" || method == "BoolVar"):
				for _, arg := range node.Args {
					if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						val := strings.ToLower(strings.Trim(lit.Value, `"`))
						if val == "update" || val == "update-golden" || val == "update-snapshots" {
							line, snip := snippetAt(node.Pos())
							findings = append(findings, AstFinding{
								Path:    relPath,
								Line:    line,
								Rule:    "GO_SNAPSHOT_UPDATE_FLAG",
								Message: "Golden/snapshot update flag detected in test file.",
								Snippet: snip,
							})
							break
						}
					}
				}
			}

		case *ast.IfStmt:
			if id, ok := node.Cond.(*ast.Ident); ok {
				if id.Name == "false" {
					line, snip := snippetAt(node.Pos())
					findings = append(findings, AstFinding{
						Path:    relPath,
						Line:    line,
						Rule:    "GO_TAUTOLOGICAL_ASSERT",
						Message: "Dead branch `if false` detected in test file.",
						Snippet: snip,
					})
				} else if id.Name == "true" && len(node.Body.List) > 0 {
					if _, isRet := node.Body.List[0].(*ast.ReturnStmt); isRet {
						line, snip := snippetAt(node.Pos())
						findings = append(findings, AstFinding{
							Path:    relPath,
							Line:    line,
							Rule:    "GO_TAUTOLOGICAL_ASSERT",
							Message: "Unconditional early return `if true { return }` detected in test file.",
							Snippet: snip,
						})
					}
				}
			}
		}
		return true
	})

	return findings
}

func InspectWorkspaceAST(projectRoot string, cfg *Config) []AstFinding {
	c := DefaultConfig()
	if cfg != nil {
		c = *cfg
	} else {
		c = LoadConfig(projectRoot)
	}
	files, err := WalkWorkspaceFiles(projectRoot, c.ExcludePatterns)
	if err != nil {
		return nil
	}
	var findings []AstFinding
	for _, f := range files {
		if !strings.HasSuffix(f.Rel, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f.Abs)
		if err != nil {
			continue
		}
		findings = append(findings, InspectGoSource(f.Rel, string(raw))...)
	}
	return findings
}
