// Package sensitivefields implements the check of struct fields
// through which fmt can print a sensitive type's secret,
// and of the reliability levels of the configured sensitive types.
package sensitivefields

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/powerman/lint-sensitive/internal/vibecode/levelcheck"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
)

// Config configures the check.
type Config struct {
	Matcher sensitive.Matcher
	Skip    sensitive.Skip

	// DetectFields makes the check report struct fields
	// where an unexported field or a non-Formatter pointer on the path
	// would let fmt print a sensitive type's secret with some verb,
	// even if no such print exists.
	// It does not affect Levels.
	DetectFields bool

	// Levels are the required reliability levels of the sensitive types.
	Levels levelcheck.Config
}

// formatDiagnostic builds the diagnostic message for a field that leaks
// through a disabled Formatter/Stringer/GoStringer path.
func formatDiagnostic(field *types.Var, factor *sensitive.DisableFactor) string {
	via := fmt.Sprintf("a non-Formatter pointer to %s", factor.Name)
	if factor.Kind == sensitive.FactorUnexportedField {
		via = fmt.Sprintf("an unexported field %q", factor.Name)
	}
	return fmt.Sprintf(
		"sensitive field %q is reachable through %s; "+
			"the sensitive type's fmt.Formatter/Stringer/GoStringer then does not fire "+
			"and the field is not structurally protected "+
			"— fmt can print its secret content",
		field.Name(), via)
}

// formatterStructs returns struct types written inside the declaration of a named type
// which implements [fmt.Formatter], including anonymous structs nested in it.
// Their fields are not checked:
// such a type is a safe terminal wherever fmt can reach it with interfaces enabled,
// and the cases where it cannot are reported at the field which holds the type.
func formatterStructs(c *sensitive.Checker, pass *analysis.Pass, in *inspector.Inspector) map[*ast.StructType]bool {
	res := make(map[*ast.StructType]bool)
	for ts := range inspector.All[*ast.TypeSpec](in) {
		obj := pass.TypesInfo.Defs[ts.Name]
		if obj == nil || !c.HasMethod(obj.Type(), sensitive.MethodFormat) {
			continue
		}
		for n := range ast.Preorder(ts.Type) {
			if st, ok := n.(*ast.StructType); ok {
				res[st] = true
			}
		}
	}
	return res
}

// checkField reports the field f of a struct declared in the analyzed package
// if fmt can print the content of a sensitive type through it.
func checkField(c *sensitive.Checker, pass *analysis.Pass, f *types.Var) {
	leaks, factor, path := c.FieldLeaks(f)
	if leaks {
		pass.Report(analysis.Diagnostic{
			Pos:     f.Pos(),
			Message: formatDiagnostic(f, factor),
			Related: sensitive.RelatedInformation(pass.Fset, path),
		})
	}
}

// detectFields reports every field of the struct types declared in the analyzed package
// through which fmt can print the content of a sensitive type.
func detectFields(
	c *sensitive.Checker, pass *analysis.Pass, in *inspector.Inspector, shouldCheck func(token.Pos) bool,
) {
	inFormatter := formatterStructs(c, pass, in)
	for st := range inspector.All[*ast.StructType](in) {
		if inFormatter[st] {
			continue
		}
		typ, ok := pass.TypesInfo.TypeOf(st).(*types.Struct)
		if !ok {
			continue
		}
		for f := range typ.Fields() {
			if shouldCheck(f.Pos()) {
				checkField(c, pass, f)
			}
		}
	}
}

// Run runs the check on one pass, which must have the result of [inspect.Analyzer].
func Run(pass *analysis.Pass, cfg Config) {
	inspectResult := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)

	c := sensitive.NewChecker(cfg.Matcher)
	shouldCheck := cfg.Skip.NewShouldCheck(pass)

	if cfg.DetectFields {
		detectFields(c, pass, inspectResult, shouldCheck)
	}
	levelcheck.Run(c, pass, cfg.Levels, shouldCheck)
}
