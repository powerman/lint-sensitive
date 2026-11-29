package sensitive

import (
	"go/ast"
	"go/token"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// Skip selects the files which diagnostics are not reported in.
type Skip struct {
	// Tests suppresses diagnostics in _test.go files.
	Tests bool

	// Generated suppresses diagnostics in generated files
	// (those containing the standard "// Code generated ... DO NOT EDIT." header).
	Generated bool
}

// NewShouldCheck returns a function which reports
// whether diagnostics should be emitted for the given position.
// When Tests is true, positions in _test.go files are skipped.
// When Generated is true, positions in generated files are skipped.
//
// The result is bound to pass and must not outlive it:
// the set of generated files is computed once here,
// because Skip is shared between passes and cannot hold it.
func (s Skip) NewShouldCheck(pass *analysis.Pass) func(pos token.Pos) bool {
	var generated map[string]bool
	if s.Generated {
		generated = generatedFiles(pass)
	}
	return func(pos token.Pos) bool {
		if s.Tests && inTestFile(pass, pos) {
			return false
		}
		f := pass.Fset.File(pos)
		return f == nil || !generated[f.Name()]
	}
}

// inTestFile reports whether pos falls within a _test.go file.
func inTestFile(pass *analysis.Pass, pos token.Pos) bool {
	f := pass.Fset.File(pos)
	return f != nil && strings.HasSuffix(f.Name(), "_test.go")
}

// generatedFiles returns the names of the pass files which are generated
// (a file whose first line matches the standard
// "// Code generated ... DO NOT EDIT." pattern).
func generatedFiles(pass *analysis.Pass) map[string]bool {
	res := make(map[string]bool)
	for _, file := range pass.Files {
		if ast.IsGenerated(file) {
			res[pass.Fset.File(file.Pos()).Name()] = true
		}
	}
	return res
}
