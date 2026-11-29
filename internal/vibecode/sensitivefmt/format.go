// Package sensitivefmt implements the check of calls of print functions
// which print the content of a sensitive value.
package sensitivefmt

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/analysis/passes/printf"
	"golang.org/x/tools/go/ast/inspector"
	"golang.org/x/tools/go/types/typeutil"

	"github.com/powerman/lint-sensitive/internal/vibecode/fmtparse"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
)

// Config configures the check.
type Config struct {
	Matcher sensitive.Matcher
	Skip    sensitive.Skip
}

// printedArg is an argument of a call together with the verb fmt prints it with.
type printedArg struct {
	expr ast.Expr
	typ  types.Type
	idx  int // Index among the arguments of the call, with a tuple expanded.
	verb sensitive.Verb
}

// Run runs the check on one pass,
// which must have the results of [inspect.Analyzer] and [printf.Analyzer].
func Run(pass *analysis.Pass, cfg Config) {
	inspectResult := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	printfResult := pass.ResultOf[printf.Analyzer].(*printf.Result)

	c := sensitive.NewChecker(cfg.Matcher)
	shouldCheck := cfg.Skip.NewShouldCheck(pass)
	for call := range inspector.All[*ast.CallExpr](inspectResult) {
		if !shouldCheck(call.Pos()) {
			continue
		}
		reported := make(map[int]bool) // One diagnostic per argument.
		for _, arg := range printedArgs(pass, printfResult, call) {
			if !reported[arg.idx] && checkPrinted(c, pass, arg) {
				reported[arg.idx] = true
			}
		}
	}
}

// checkPrinted reports the argument if fmt prints the content of a sensitive type through it.
func checkPrinted(c *sensitive.Checker, pass *analysis.Pass, arg printedArg) bool {
	var path []sensitive.WalkStep
	leaks, factor := c.LeaksAsArg(arg.typ, arg.verb, &path)
	if !leaks {
		return false
	}
	pass.Report(analysis.Diagnostic{
		Pos:     arg.expr.Pos(),
		Message: printedDiagnostic(arg.typ, arg.verb, factor, path),
		Related: sensitive.RelatedInformation(pass.Fset, path),
	})
	return true
}

// printedDiagnostic builds the diagnostic message for a value of type t
// whose sensitive type leaks when printed with verb.
func printedDiagnostic(t types.Type, verb sensitive.Verb, factor *sensitive.DisableFactor, path []sensitive.WalkStep) string {
	msg := fmt.Sprintf("sensitive value of type %s printed with %s exposes the secret", sensitive.ShortTypeString(t), verb)
	if len(path) > 0 {
		if name, ok := strings.CutPrefix(path[0].Desc, sensitive.LeakStepPrefix); ok {
			msg += " of " + sensitive.LeakStepPrefix + name
		}
	}
	switch factor.Kind {
	case sensitive.FactorUnexportedField:
		msg += fmt.Sprintf(" through an unexported field %q", factor.Name)
	case sensitive.FactorNonFormatterPointer:
		msg += fmt.Sprintf(" through a pointer to %s", factor.Name)
	}
	return msg
}

// printedArgs returns the arguments of call which a print function prints
// with the verbs of the format string,
// or nil if call is not such a call or its arguments cannot be matched statically.
func printedArgs(pass *analysis.Pass, res *printf.Result, call *ast.CallExpr) []printedArg {
	if call.Ellipsis.IsValid() { // Arguments are forwarded as a slice.
		return nil
	}
	fn, ok := typeutil.Callee(pass.TypesInfo, call).(*types.Func)
	if !ok {
		return nil
	}
	kind := res.Kind(fn)
	if fn.FullName() == "fmt.Errorf" { // Kind reports it as KindPrintf.
		kind = printf.KindErrorf
	}
	sig, ok := fn.Type().(*types.Signature)
	if kind == printf.KindNone || !ok || !sig.Variadic() {
		return nil
	}
	argsIdx := sig.Params().Len() - 1 // The variadic parameter.
	all := callArgs(pass, call)
	if len(all) < argsIdx {
		return nil
	}
	if kind == printf.KindPrint {
		args := all[argsIdx:]
		for i := range args {
			args[i].verb = sensitive.Verb{Rune: 'v'}
		}
		return args
	}

	formatIdx := argsIdx - 1
	if formatIdx < 0 {
		return nil
	}
	// The format which is a result of a tuple call is not a constant.
	tv := pass.TypesInfo.Types[all[formatIdx].expr]
	if tv.Value == nil || tv.Value.Kind() != constant.String {
		return nil
	}
	args := all[formatIdx+1:]
	var res2 []printedArg
	for _, op := range fmtparse.Parse(constant.StringVal(tv.Value)) {
		// %w is an error of vet outside of Errorf, and fmt prints it with badVerb there.
		if op.Arg >= len(args) || op.Verb == 'w' && kind != printf.KindErrorf {
			continue
		}
		arg := args[op.Arg]
		arg.verb = sensitive.Verb{Rune: op.Verb, Sharp: op.Sharp}
		res2 = append(res2, arg)
	}
	return res2
}

// callArgs returns the arguments of call with their types.
// A call of a function with several results, which can only be the sole argument,
// is expanded into its results, all of them at the position of that call.
func callArgs(pass *analysis.Pass, call *ast.CallExpr) []printedArg {
	if len(call.Args) == 1 {
		if tuple, ok := pass.TypesInfo.TypeOf(call.Args[0]).(*types.Tuple); ok {
			res := make([]printedArg, tuple.Len())
			for i := range res {
				res[i] = printedArg{expr: call.Args[0], typ: tuple.At(i).Type(), idx: i}
			}
			return res
		}
	}
	res := make([]printedArg, len(call.Args))
	for i, expr := range call.Args {
		res[i] = printedArg{expr: expr, typ: pass.TypesInfo.TypeOf(expr), idx: i}
	}
	return res
}
