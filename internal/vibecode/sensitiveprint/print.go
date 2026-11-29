// Package sensitiveprint implements the sensitiveprint analyzer:
// builtin print/println with a sensitive argument.
package sensitiveprint

import (
	"go/ast"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/powerman/lint-sensitive/internal/vibecode"
)

// Config configures the analyzer.
type Config struct {
	Matcher vibecode.Matcher
	Skip    vibecode.Skip
}

// New creates the analyzer with the given dependencies.
// The analyzer reads cfg when it runs, so cfg may be filled after New (e.g. by flags).
func New(requires []*analysis.Analyzer, cfg *Config) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     "sensitiveprint",
		Doc:      "detect builtin print/println calls with basic-kind sensitive arguments",
		Requires: requires,
		Run: func(pass *analysis.Pass) (any, error) {
			return runPrint(pass, *cfg)
		},
	}
}

// runPrint runs the analyzer on one pass.
func runPrint(pass *analysis.Pass, cfg Config) (any, error) {
	inspectResult := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	shouldCheck := cfg.Skip.NewShouldCheck(pass)

	for call := range inspector.All[*ast.CallExpr](inspectResult) {
		name := printBuiltin(pass, call)
		if name == "" || !shouldCheck(call.Pos()) {
			continue
		}
		hasSensitive := slices.ContainsFunc(call.Args, func(arg ast.Expr) bool {
			t := pass.TypesInfo.TypeOf(arg)
			return t != nil && cfg.Matcher.IsSensitiveBasic(t)
		})
		if hasSensitive {
			pass.Reportf(call.Pos(),
				"sensitive value passed to builtin %s leaks raw value (it bypasses redaction); use a redacting printer",
				name)
		}
	}

	//nolint:nilnil // Returning nil, nil is standard for go/analysis analyzers.
	return nil, nil
}

// printBuiltin returns the name of the builtin print or println which call calls,
// or an empty string for any other call.
func printBuiltin(pass *analysis.Pass, call *ast.CallExpr) string {
	ident, ok := call.Fun.(*ast.Ident)
	if !ok {
		return ""
	}
	builtin, ok := pass.TypesInfo.Uses[ident].(*types.Builtin)
	if !ok || builtin.Name() != "print" && builtin.Name() != "println" {
		return ""
	}
	return builtin.Name()
}
