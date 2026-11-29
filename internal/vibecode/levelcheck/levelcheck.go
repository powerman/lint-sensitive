// Package levelcheck checks the optional reliability levels (-require-*)
// of the configured sensitive types used in the analyzed package.
package levelcheck

import (
	"cmp"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"
	"golang.org/x/tools/go/types/typeutil"

	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
)

// Config selects the surfaces which every configured sensitive type must be protected on.
type Config struct {
	// MarshalJSON requires encoding.TextMarshaler or json.Marshaler, or an opaque struct.
	MarshalJSON bool
	// MarshalText requires encoding.TextMarshaler, or an opaque String-level safe struct.
	MarshalText bool
	// Format requires fmt.Formatter or structural protection.
	Format bool
	// GoString requires fmt.GoStringer, fmt.Formatter or structural protection.
	GoString bool
	// String requires fmt.Stringer, fmt.Formatter or structural protection.
	String bool
}

// requires captures which surfaces a [sensitive.TypeClass] satisfies
// (used as the return type of levelCheck).
type requires struct {
	marshalJSONSafe bool
	marshalTextSafe bool
	formatSafe      bool
	goStringSafe    bool
	stringSafe      bool
}

// levelCheck evaluates c against the reliability surfaces.
// Each returned field reports whether c satisfies that surface.
// With viaPointer the type is used only as *T, so the methods of *T count too.
func levelCheck(c sensitive.TypeClass, viaPointer bool) requires {
	has := func(flag bool, name string) bool { return flag || viaPointer && c.PtrOnly[name] }
	formatter := has(c.FmtFormatter, sensitive.MethodFormat)
	stringer := has(c.FmtStringer, sensitive.MethodString)
	goStringer := has(c.FmtGoStringer, sensitive.MethodGoString)
	jsonMarshaler := has(c.JSONMarshaler, sensitive.MethodMarshalJSON)
	textMarshaler := has(c.TextMarshaler, sensitive.MethodMarshalText)
	stringSafe := stringer || formatter || c.StructurallySafe
	return requires{
		marshalJSONSafe: textMarshaler || jsonMarshaler || c.Opaque,
		marshalTextSafe: textMarshaler || c.Opaque && stringSafe,
		formatSafe:      formatter || c.StructurallySafe,
		goStringSafe:    goStringer || formatter || c.StructurallySafe,
		stringSafe:      stringSafe,
	}
}

// collectType records pos in first
// if t is a configured sensitive type (after resolving aliases),
// pos is not skipped by skip-tests or skip-generated,
// and it precedes the position recorded earlier for this type.
// The map is keyed by type identity because instances of one generic type
// created in different packages are different pointers.
func collectType(
	m sensitive.Matcher,
	shouldCheck func(token.Pos) bool,
	t types.Type,
	pos token.Pos,
	first *typeutil.Map,
) {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || !m.IsSensitiveNamed(named) {
		return
	}
	if prev, seen := first.At(named).(token.Pos); seen && prev <= pos {
		return
	}
	if shouldCheck(pos) {
		first.Set(named, pos)
	}
}

// typeUse is a configured sensitive type found in the analyzed package.
type typeUse struct {
	named      *types.Named
	pos        token.Pos
	viaPointer bool // Every use of the type is the pointer form.
}

// typeIdent returns the identifier of the type name which e denotes,
// looking through parentheses, package qualifiers and type arguments.
// It returns nil when e is not a type name.
func typeIdent(e ast.Expr) *ast.Ident {
	for {
		switch x := e.(type) {
		case *ast.Ident:
			return x
		case *ast.ParenExpr:
			e = x.X
		case *ast.SelectorExpr:
			return x.Sel
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		default:
			return nil
		}
	}
}

// Run checks all configured sensitive types found in the analyzed package
// against the reliability levels selected by cfg
// and emits diagnostics for any that do not meet the required protection level.
// It reports at the first use of each type, in the order of positions.
// See ARCHITECTURE.md ("Reliability levels") for what a use is and how a type is checked.
func Run(c *sensitive.Checker, pass *analysis.Pass, cfg Config, shouldCheck func(token.Pos) bool) {
	demanded := requires{
		marshalJSONSafe: cfg.MarshalJSON,
		marshalTextSafe: cfg.MarshalText,
		formatSafe:      cfg.Format,
		goStringSafe:    cfg.GoString,
		stringSafe:      cfg.String,
	}
	if demanded == (requires{}) {
		return
	}

	reported := make(map[levelReport]bool)
	for _, u := range collectUses(c, pass, shouldCheck) {
		emitLevelDiagnostics(c, pass, u, demanded, reported)
	}
}

// collectUses returns the configured sensitive types found in the analyzed package,
// each with the position of its first use, ordered by position.
// See [Run] for what a use is.
func collectUses(c *sensitive.Checker, pass *analysis.Pass, shouldCheck func(token.Pos) bool) []typeUse {
	ptrIdents, held := pointerForms(pass)

	// The first position of each configured sensitive type, by the form of its use.
	var firstValue, firstPtr typeutil.Map
	collectIdent := func(id *ast.Ident, t types.Type) {
		first := &firstValue
		if ptrIdents[id] {
			first = &firstPtr
		}
		collectType(c.Matcher, shouldCheck, t, id.Pos(), first)
	}

	eachTypeName(pass, collectIdent)

	// Expressions of the type, even when the code never names it,
	// e.g. a result of a constructor.
	for expr, tv := range pass.TypesInfo.Types {
		if !tv.IsValue() || held[expr] {
			continue
		}
		t := types.Unalias(tv.Type)
		if ptr, ok := t.(*types.Pointer); ok {
			collectType(c.Matcher, shouldCheck, ptr.Elem(), expr.Pos(), &firstPtr)
			continue
		}
		collectType(c.Matcher, shouldCheck, t, expr.Pos(), &firstValue)
		// A defined pointer type has no methods: fmt prints the pointee as a T value.
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			collectType(c.Matcher, shouldCheck, ptr.Elem(), expr.Pos(), &firstValue)
		}
	}

	return sortedUses(&firstValue, &firstPtr)
}

// eachTypeName calls visit for every identifier which declares or refers to a type
// with the type it denotes.
func eachTypeName(pass *analysis.Pass, visit func(*ast.Ident, types.Type)) {
	// Local type declarations.
	// A generic type is visited as its origin: there it is the type for any type argument.
	for id, obj := range pass.TypesInfo.Defs {
		if tn, ok := obj.(*types.TypeName); ok {
			visit(id, tn.Type())
		}
	}

	// External type references.
	for id, obj := range pass.TypesInfo.Uses {
		tn, ok := obj.(*types.TypeName)
		// The instance of a generic type or alias is visited from Instances below:
		// its object has unbound type parameters.
		if _, inst := pass.TypesInfo.Instances[id]; !ok || inst {
			continue
		}
		visit(id, tn.Type())
	}

	// Instances of generic types.
	// Instances of generic functions are not Named and are skipped by the callers.
	for id, inst := range pass.TypesInfo.Instances {
		visit(id, inst.Type)
	}
}

// pointerForms returns the identifiers of type names in the pointer form
// and the expressions of type T which the program can hold only as *T:
// the operand of & in &T{} and the argument of new.
func pointerForms(pass *analysis.Pass) (idents map[*ast.Ident]bool, held map[ast.Expr]bool) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	idents = make(map[*ast.Ident]bool)
	held = make(map[ast.Expr]bool)

	definedPtr := definedPointerOperands(insp)
	for star := range inspector.All[*ast.StarExpr](insp) {
		if !definedPtr[star] {
			markIdent(idents, star.X)
		}
	}

	for x := range inspector.All[*ast.UnaryExpr](insp) {
		lit, ok := ast.Unparen(x.X).(*ast.CompositeLit)
		if ok && x.Op == token.AND && lit.Type != nil {
			markIdent(idents, lit.Type)
			markHeld(held, x.X)
		}
	}

	for call := range inspector.All[*ast.CallExpr](insp) {
		if !isNewCall(pass, call) {
			continue
		}
		if arg := call.Args[0]; pass.TypesInfo.Types[arg].IsType() {
			markIdent(idents, arg)
		} else {
			// Go 1.26+ new(expr).
			markHeld(held, arg)
		}
	}
	return idents, held
}

// definedPointerOperands returns the operands of the pointer type
// in the declaration of a defined (non-alias) type, like type PT *T.
// They are not the pointer form: PT has no methods.
func definedPointerOperands(insp *inspector.Inspector) map[*ast.StarExpr]bool {
	res := make(map[*ast.StarExpr]bool)
	for ts := range inspector.All[*ast.TypeSpec](insp) {
		if star, ok := ast.Unparen(ts.Type).(*ast.StarExpr); ok && ts.Assign == token.NoPos {
			res[star] = true
		}
	}
	return res
}

// markIdent adds the identifier of the type name which e denotes to idents.
func markIdent(idents map[*ast.Ident]bool, e ast.Expr) {
	if id := typeIdent(e); id != nil {
		idents[id] = true
	}
}

// markHeld adds e and the expressions inside its parentheses to held:
// go/types records a type for each ParenExpr too.
func markHeld(held map[ast.Expr]bool, e ast.Expr) {
	for {
		held[e] = true
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return
		}
		e = p.X
	}
}

// isNewCall reports whether call is a call of the builtin new with one argument.
func isNewCall(pass *analysis.Pass, call *ast.CallExpr) bool {
	id, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok || len(call.Args) != 1 {
		return false
	}
	b, ok := pass.TypesInfo.Uses[id].(*types.Builtin)
	return ok && b.Name() == "new"
}

// sortedUses merges the first positions of the value and pointer forms into uses:
// a type with a value form is a value use, the others are pointer uses.
func sortedUses(firstValue, firstPtr *typeutil.Map) []typeUse {
	var uses []typeUse
	for _, t := range firstValue.Keys() {
		uses = append(uses, typeUse{named: t.(*types.Named), pos: firstValue.At(t).(token.Pos)})
	}
	for _, t := range firstPtr.Keys() {
		if firstValue.At(t) == nil {
			uses = append(uses, typeUse{named: t.(*types.Named), pos: firstPtr.At(t).(token.Pos), viaPointer: true})
		}
	}
	slices.SortFunc(uses, func(a, b typeUse) int {
		return cmp.Or(
			cmp.Compare(a.pos, b.pos),
			strings.Compare(a.named.String(), b.named.String()),
		)
	})
	return uses
}

// levelReport identifies a diagnostic emitted by emitLevelDiagnostics.
// The message names a generic type without type arguments,
// so the diagnostics of its instances which fail for the same reason are indistinguishable.
// One of them is enough: once it is fixed, the next run reports the next one.
type levelReport struct {
	origin *types.TypeName
	msg    string
}

// emitLevelDiagnostics emits one diagnostic per unmet reliability requirement
// for the given type use,
// unless the same diagnostic is already in reported.
func emitLevelDiagnostics(
	c *sensitive.Checker,
	pass *analysis.Pass,
	use typeUse,
	demanded requires,
	reported map[levelReport]bool,
) {
	named := use.named
	cls := c.Classify(named)
	satisfies := levelCheck(*cls, use.viaPointer)
	typeName := sensitive.QualifiedName(named)
	if use.viaPointer {
		typeName = "*" + typeName
	}

	for _, d := range surfaces(demanded, satisfies) {
		msg := levelMessage(typeName, d, cls, use)
		if msg == "" {
			continue
		}
		key := levelReport{origin: named.Origin().Obj(), msg: msg}
		if reported[key] {
			continue
		}
		reported[key] = true
		pass.Report(analysis.Diagnostic{Pos: use.pos, Message: msg})
	}
}

// levelMessage returns the diagnostic for the surface d of the type typeName,
// or an empty string when the surface needs none.
func levelMessage(typeName string, d surface, cls *sensitive.TypeClass, use typeUse) string {
	// A revealing method fails the surface whatever other safeguards the type has.
	revealing := revealingServing(cls.Revealing, d.servedBy)
	if !d.demand || d.satisfy && revealing == "" {
		return ""
	}
	msg := "configured sensitive type " + typeName + " does not guarantee " + d.name
	if revealing != "" {
		return msg + ": " + revealing + " outputs the secret"
	}
	msg += ": " + d.reason
	if !use.viaPointer {
		msg += ptrOnlyHint(cls.PtrOnly, d.methods)
	}
	return msg
}

// surface is one reliability requirement and whether the type satisfies it.
type surface struct {
	demand, satisfy bool
	name, reason    string
	methods         []string // methods which would satisfy the surface
	servedBy        []string // methods which may output the secret on the surface
}

// surfaces lists the reliability requirements in the order of their diagnostics.
func surfaces(demanded, satisfies requires) []surface {
	return []surface{
		{
			demanded.marshalJSONSafe, satisfies.marshalJSONSafe,
			"JSON marshal safety",
			"the type neither implements encoding.TextMarshaler nor json.Marshaler, " +
				"and is not an opaque struct",
			[]string{sensitive.MethodMarshalJSON, sensitive.MethodMarshalText},
			[]string{sensitive.MethodMarshalJSON, sensitive.MethodMarshalText},
		},
		{
			demanded.marshalTextSafe, satisfies.marshalTextSafe,
			"text marshal safety",
			"the type does not implement encoding.TextMarshaler, " +
				"and is not an opaque String-level safe struct",
			[]string{sensitive.MethodMarshalText},
			// log/slog TextHandler falls back to %+v when there is no MarshalText.
			[]string{sensitive.MethodMarshalText, sensitive.MethodString, sensitive.MethodFormat},
		},
		{
			demanded.formatSafe, satisfies.formatSafe,
			"format-level safety",
			"the type does not implement fmt.Formatter and is not structurally protected",
			[]string{sensitive.MethodFormat},
			[]string{sensitive.MethodFormat},
		},
		{
			demanded.goStringSafe, satisfies.goStringSafe,
			"GoString-level safety",
			"the type does not implement fmt.GoStringer or fmt.Formatter, " +
				"and is not structurally protected",
			[]string{sensitive.MethodFormat, sensitive.MethodGoString},
			[]string{sensitive.MethodFormat, sensitive.MethodGoString},
		},
		{
			demanded.stringSafe, satisfies.stringSafe,
			"String-level safety",
			"the type does not implement fmt.Stringer or fmt.Formatter, " +
				"and is not structurally protected",
			[]string{sensitive.MethodFormat, sensitive.MethodString},
			[]string{sensitive.MethodFormat, sensitive.MethodString},
		},
	}
}

// ptrOnlyHint explains why a type with a suitable method on a pointer receiver
// is still reported:
// fmt and encoding/json do not call such a method for a non-addressable value.
// It returns an empty string when none of the methods is pointer-receiver-only.
func ptrOnlyHint(ptrOnly map[string]bool, methods []string) string {
	var found []string
	for _, name := range methods {
		if ptrOnly[name] {
			found = append(found, name)
		}
	}
	if len(found) == 0 {
		return ""
	}
	return " (declared only on a pointer receiver, so not called for a T value: " +
		strings.Join(found, ", ") + ")"
}

// revealingServing returns the names of the methods in servedBy
// which are known to output the secret, joined by ", ".
func revealingServing(revealing map[string]bool, servedBy []string) string {
	var found []string
	for _, name := range servedBy {
		if revealing[name] {
			found = append(found, name)
		}
	}
	return strings.Join(found, ", ")
}
