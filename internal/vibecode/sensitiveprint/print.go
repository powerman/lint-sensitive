// Package sensitiveprint implements the check of builtin print/println
// with a sensitive argument.
package sensitiveprint

import (
	"go/ast"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
)

// Config configures the check.
type Config struct {
	Matcher sensitive.Matcher
	Skip    sensitive.Skip
}

// Run runs the check on one pass, which must have the result of [inspect.Analyzer].
func Run(pass *analysis.Pass, cfg Config) {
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
