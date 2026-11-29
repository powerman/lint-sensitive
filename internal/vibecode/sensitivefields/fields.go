// Package sensitivefields implements the sensitivefields analyzer:
// struct fields through which fmt can print a safe type's secret,
// and the reliability levels of the configured safe types.
package sensitivefields

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/powerman/lint-sensitive/internal/vibecode"
	"github.com/powerman/lint-sensitive/internal/vibecode/levelcheck"
)

// Config configures the analyzer.
type Config struct {
	Matcher vibecode.Matcher
	Skip    vibecode.Skip

	// DetectFields makes the analyzer report struct fields
	// where an unexported field or a non-Formatter pointer on the path
	// would let fmt print a safe type's secret with some verb,
	// even if no such print exists.
	// It does not affect Levels.
	DetectFields bool

	// Levels are the required reliability levels of the safe types.
	Levels levelcheck.Config
}

// New creates the analyzer with the given dependencies.
// The analyzer reads cfg when it runs, so cfg may be filled after New (e.g. by flags).
func New(requires []*analysis.Analyzer, cfg *Config) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "sensitivefields",
		Doc: "check the required reliability levels of safe types and, when enabled, " +
			"detect struct fields through which fmt can print the content of a sensitive value",
		Requires: requires,
		Run: func(pass *analysis.Pass) (any, error) {
			return runFields(pass, *cfg)
		},
	}
}

// formatDiagnostic builds the diagnostic message for a field that leaks
// through a disabled Formatter/Stringer/GoStringer path.
func formatDiagnostic(field *types.Var, factor *vibecode.DisableFactor) string {
	via := fmt.Sprintf("a non-Formatter pointer to %s", factor.Name)
	if factor.Kind == vibecode.FactorUnexportedField {
		via = fmt.Sprintf("an unexported field %q", factor.Name)
	}
	return fmt.Sprintf(
		"sensitive field %q is reachable through %s; "+
			"the safe type's fmt.Formatter/Stringer/GoStringer then does not fire "+
			"and the field is not structurally protected "+
			"— fmt can print its secret content",
		field.Name(), via)
}

// formatterStructs returns struct types written inside the declaration of a named type
// which implements [fmt.Formatter], including anonymous structs nested in it.
// Their fields are not checked:
// such a type is a safe terminal wherever fmt can reach it with interfaces enabled,
// and the cases where it cannot are reported at the field which holds the type.
func formatterStructs(c *vibecode.Checker, pass *analysis.Pass, in *inspector.Inspector) map[*ast.StructType]bool {
	res := make(map[*ast.StructType]bool)
	for ts := range inspector.All[*ast.TypeSpec](in) {
		obj := pass.TypesInfo.Defs[ts.Name]
		if obj == nil || !c.HasMethod(obj.Type(), vibecode.MethodFormat) {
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
// if fmt can print the content of a safe type through it.
func checkField(c *vibecode.Checker, pass *analysis.Pass, f *types.Var) {
	leaks, factor, path := c.FieldLeaks(f)
	if leaks {
		pass.Report(analysis.Diagnostic{
			Pos:     f.Pos(),
			Message: formatDiagnostic(f, factor),
			Related: vibecode.RelatedInformation(pass.Fset, path),
		})
	}
}

// detectFields reports every field of the struct types declared in the analyzed package
// through which fmt can print the content of a safe type.
func detectFields(
	c *vibecode.Checker, pass *analysis.Pass, in *inspector.Inspector, shouldCheck func(token.Pos) bool,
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

// runFields runs the analyzer on one pass.
func runFields(pass *analysis.Pass, cfg Config) (any, error) {
	inspectResult := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)

	c := vibecode.NewChecker(cfg.Matcher)
	shouldCheck := cfg.Skip.NewShouldCheck(pass)

	if cfg.DetectFields {
		detectFields(c, pass, inspectResult, shouldCheck)
	}
	levelcheck.Run(c, pass, cfg.Levels, shouldCheck)

	//nolint:nilnil // Returning nil, nil is standard for go/analysis analyzers.
	return nil, nil
}
