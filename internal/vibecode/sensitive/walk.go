package sensitive

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/analysis"
)

// DisableFactor records the first factor on the path
// that disables [fmt.Formatter]/[fmt.Stringer]/[fmt.GoStringer] interface dispatch.
type DisableFactor struct {
	Kind string // one of the Factor* constants
	Name string // field name or pointer type description
}

// Kinds of DisableFactor.
const (
	FactorUnexportedField     = "unexportedField"
	FactorNonFormatterPointer = "nonFormatterPointer"
)

// printMode is how fmt prints the values which walk reaches, see ARCHITECTURE.md ("The walk").
type printMode uint8

const (
	stateClean     printMode = iota // Methods are called, the verb of the caller is used.
	stateNoMethods                  // Inside an unexported field: no methods, the verb is kept.
	stateErroring                   // Inside the pointer which caused badVerb.
)

// printState is the print mode and the verb of the caller.
// A known verb means the call-site check,
// which also checks a sensitive type without fmt methods;
// the verb is kept in stateErroring for that reason only.
type printState struct {
	mode printMode
	verb Verb
}

// walkKey is the memoization key of walk.
type walkKey struct {
	t  types.Type
	st printState
}

// WalkStep is one hop of the path which walk found
// from a checked field to a leaking sensitive type.
type WalkStep struct {
	Pos  token.Pos // May be token.NoPos or unresolvable, e.g. for types without a declaration.
	Desc string
}

// ShortTypeString formats t with package names instead of package paths.
func ShortTypeString(t types.Type) string {
	return types.TypeString(t, func(p *types.Package) string { return p.Name() })
}

// RelatedInformation converts the path found by walk into diagnostic's related entries.
// Entries go from the outermost hop (right below the reported field) to the sensitive type.
// Hops without a resolvable position are dropped:
// positions of types from other packages are not always available.
func RelatedInformation(fset *token.FileSet, path []WalkStep) []analysis.RelatedInformation {
	var related []analysis.RelatedInformation
	for _, s := range slices.Backward(path) {
		if posn := fset.Position(s.Pos); !posn.IsValid() {
			continue
		}
		related = append(related, analysis.RelatedInformation{Pos: s.Pos, Message: s.Desc})
	}
	return related
}

// FieldLeaks reports whether fmt can print the content of a sensitive type through the field f
// of a struct, whatever verb the caller uses.
// The disable factor and the path are described at [Checker.walk].
func (c *Checker) FieldLeaks(f *types.Var) (leaks bool, factor *DisableFactor, path []WalkStep) {
	st, factor := enterField(f, printState{mode: stateClean}, &DisableFactor{})
	leaks = c.walk(f.Type(), st, make(map[walkKey]bool), factor, &path)
	return leaks, factor, path
}

// fieldStep describes the struct field on a leaking path.
func fieldStep(f *types.Var) WalkStep {
	kind := "field"
	if !f.Exported() {
		kind = "unexported field"
	}
	return WalkStep{
		Pos:  f.Pos(),
		Desc: fmt.Sprintf("%s %q of type %s", kind, f.Name(), ShortTypeString(f.Type())),
	}
}

// LeakStepPrefix starts the Desc of the last [WalkStep] of a path,
// which is followed by the name of the leaking sensitive type.
const LeakStepPrefix = "sensitive type "

// leakStep describes the sensitive type at the end of a leaking path.
func leakStep(named *types.Named) WalkStep {
	return WalkStep{
		Pos:  named.Obj().Pos(),
		Desc: LeakStepPrefix + ShortTypeString(named),
	}
}

// walk is the Formatter-termination walk, see ARCHITECTURE.md ("The walk").
// It returns true when a sensitive type reachable through t would leak its secret content
// when fmt prints t in the print state st.
// visited prevents infinite recursion on cyclic types;
// it is keyed by st too, because a type is safe or leaking depending on it.
// factorAt must not be nil;
// when walk returns true, it holds the first disable factor on the path, if any.
// It is left unchanged when walk returns false,
// so that a factor is not reported as the reason of an unrelated leak found later.
// When walk returns true, path receives the hops of the leaking path
// ordered from the innermost (the sensitive type) to the outermost,
// excluding the walked type itself.
func (c *Checker) walk(t types.Type, st printState, visited map[walkKey]bool, factorAt *DisableFactor, path *[]WalkStep) bool {
	t = types.Unalias(t)
	if _, isPtr := t.Underlying().(*types.Pointer); !isPtr && c.wrapsNonError(t, st) {
		st.mode = stateErroring
	}
	key := walkKey{t: t, st: st}
	if visited[key] {
		return false
	}

	if named, ok := c.SensitiveNamed(t); ok {
		return c.walkSensitive(named, st, path)
	}

	visited[key] = true

	switch u := t.(type) {
	case *types.Pointer:
		return c.walkPointer(t, u, st, visited, factorAt, path)
	case *types.Struct:
		return c.walkStruct(u, st, visited, factorAt, path)
	case *types.Slice:
		return c.walk(u.Elem(), st, visited, factorAt, path)
	case *types.Array:
		return u.Len() > 0 && c.walk(u.Elem(), st, visited, factorAt, path)
	case *types.Map:
		return c.walk(u.Key(), st, visited, factorAt, path) ||
			c.walk(u.Elem(), st, visited, factorAt, path)
	case *types.Interface:
		// Only SecretExposer interfaces are flagged, see ARCHITECTURE.md ("The walk").
		return c.isSecretExposer(u) && st.mode != stateClean
	case *types.Named:
		return c.walkNamed(u, st, visited, factorAt, path)
	default:
		return false // Chan, Signature, Basic: address/header/primitive.
	}
}

// walkSensitive is walk for the sensitive type named, which is a terminal.
// With fmt interfaces enabled the sensitive type is safe.
// Otherwise, if it implements any of them
// AND has no structural protection, its content leaks.
// With a known verb, fmt interfaces are enabled only for the methods which serve that verb.
func (c *Checker) walkSensitive(named *types.Named, st printState, path *[]WalkStep) bool {
	cls := c.Classify(named)
	exposed := st.mode != stateClean || st.verb.known() && !c.fires(named, st)
	// The declaration check does not report a type without fmt methods,
	// but a call which prints such a value does leak it.
	leaks := exposed &&
		(cls.FmtFormatter || cls.FmtStringer || cls.FmtGoStringer || st.verb.known()) &&
		!cls.StructurallySafe
	if leaks {
		*path = append(*path, leakStep(named))
	}
	return leaks
}

// walkStruct is walk for the struct type u.
func (c *Checker) walkStruct(u *types.Struct, st printState,
	visited map[walkKey]bool, factorAt *DisableFactor, path *[]WalkStep,
) bool {
	for f := range u.Fields() {
		fst, factor := enterField(f, st, factorAt)
		if !c.walk(f.Type(), fst, visited, factor, path) {
			continue
		}
		// A new factor is published only when the walk leaks (see walkPointer).
		if factor != factorAt {
			*factorAt = *factor
		}
		*path = append(*path, fieldStep(f))
		return true
	}
	return false
}

// enterField returns the print state and the disable factor to walk the type of the field f
// of a struct which fmt prints in the state st with the factor factorAt.
// An unexported field turns methods off,
// and becomes the factor unless the path already has one.
func enterField(f *types.Var, st printState, factorAt *DisableFactor) (printState, *DisableFactor) {
	if f.Exported() {
		return st, factorAt
	}
	if st.mode == stateClean {
		st.mode = stateNoMethods
	}
	if factorAt.Kind == "" {
		factorAt = &DisableFactor{Kind: FactorUnexportedField, Name: f.Name()}
	}
	return st, factorAt
}

// walkNamed is walk for the named type u which is not a sensitive type.
func (c *Checker) walkNamed(u *types.Named, st printState,
	visited map[walkKey]bool, factorAt *DisableFactor, path *[]WalkStep,
) bool {
	// A defined pointer type has no methods.
	if p, ok := u.Underlying().(*types.Pointer); ok {
		return c.walkPointer(u, p, st, visited, factorAt, path)
	}
	// A Formatter reached with fmt interfaces still enabled is a safe terminal
	// (see ARCHITECTURE.md, "What fmt does").
	// A known verb also makes a terminal of the type with a method which serves that verb.
	if c.fires(u, st) {
		return false
	}
	if !c.walk(u.Underlying(), st, visited, factorAt, path) {
		return false
	}
	// A SecretExposer interface has no step of its own.
	if _, ok := u.Underlying().(*types.Interface); ok {
		*path = append(*path, leakStep(u))
	}
	return true
}

// walkPointer is walk for the pointer type p which fmt holds as holder:
// p itself or a defined type whose underlying type is p.
// The method set is always taken from holder, which is empty for a defined pointer type.
func (c *Checker) walkPointer(holder types.Type, p *types.Pointer, st printState,
	visited map[walkKey]bool, factorAt *DisableFactor, path *[]WalkStep,
) bool {
	// Under badVerb every pointer below the one which caused it prints as an address.
	if st.mode == stateErroring {
		return false
	}
	// A Formatter pointer reached on a clean path is a safe terminal.
	if c.fires(holder, st) {
		return false
	}
	// Under badVerb at depth 0, fmt only dereferences the pointer
	// when the pointee is a compound kind (Struct/Slice/Array/Map).
	// *<non-compound> pointers always go to fmtPointer, which prints the address.
	if !isCompoundKind(p.Elem()) {
		return false
	}
	// Below the top level a pointer prints as an address under such verbs, without badVerb.
	if st.verb.pointerPrintsAddress() {
		return false
	}
	// The factor is published to factorAt only when the walk leaks,
	// otherwise it would be reported as the reason of an unrelated leak found later.
	factor := *factorAt
	if factor.Kind == "" {
		factor = DisableFactor{Kind: FactorNonFormatterPointer, Name: p.Elem().String()}
	}
	if named, ok := c.SensitiveNamed(p.Elem()); ok {
		// fmt calls the methods of *T only when it holds *T itself on a clean path.
		// Otherwise the pointer leaks if *T has a fmt method which is disabled by the path
		// and T has no structural protection.
		_, definedPtr := holder.(*types.Named)
		cls := c.Classify(named)
		// With a known verb the methods which serve it have been checked above.
		assumeFires := st.mode == stateClean && !definedPtr && !st.verb.known()
		if assumeFires || !cls.ptrFmt() && !st.verb.known() || cls.StructurallySafe {
			return false
		}
		*path = append(*path, leakStep(named))
	} else if !c.walk(p.Elem(), printState{mode: stateErroring, verb: st.verb}, visited, &factor, path) {
		return false
	}
	*factorAt = factor
	*path = append(*path, c.pointerStep(holder, p))
	return true
}

// pointerStep describes the hop through a pointer which fmt holds as holder.
// A Formatter pointer gets here only where methods are off,
// so it is not called "non-Formatter".
func (c *Checker) pointerStep(holder types.Type, p *types.Pointer) WalkStep {
	if named, ok := holder.(*types.Named); ok {
		return WalkStep{
			Pos: named.Obj().Pos(),
			Desc: "non-Formatter pointer type " + ShortTypeString(holder) +
				" to " + ShortTypeString(p.Elem()),
		}
	}
	step := WalkStep{Desc: "pointer to " + ShortTypeString(p.Elem())}
	if !c.HasMethod(holder, MethodFormat) {
		step.Desc = "non-Formatter " + step.Desc
	}
	if named, ok := types.Unalias(p.Elem()).(*types.Named); ok {
		step.Pos = named.Obj().Pos()
	}
	return step
}
