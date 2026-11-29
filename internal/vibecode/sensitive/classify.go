package sensitive

import (
	"fmt"
	"go/types"
	"log"
	"maps"
	"slices"
)

// TypeClass records the classification of a configured sensitive type.
type TypeClass struct {
	FmtFormatter     bool // t implements fmt.Formatter
	FmtStringer      bool // t implements fmt.Stringer
	FmtGoStringer    bool // t implements fmt.GoStringer
	JSONMarshaler    bool // t implements json.Marshaler
	TextMarshaler    bool // t implements encoding.TextMarshaler
	StructurallySafe bool
	Opaque           bool // t is a struct whose non-public fields are all unexported and not embedded

	// PublicFields holds names of the fields skipped by the structural and opaque checks
	// as known not to hold the secret (see Config.Public).
	PublicFields []string

	// PtrOnly holds names of the methods above which only *t has,
	// so they are not called on a t value and do not count as implemented.
	PtrOnly map[string]bool

	// Revealing holds names of the methods which match an interface by signature
	// but output the secret (see Config.Revealing).
	// They are removed from the flags above and from PtrOnly,
	// and they fail every surface they serve (see surfaces).
	Revealing map[string]bool
}

// Classify performs lazy classification of a configured sensitive type.
// It caches the result in c.classes.
func (c *Checker) Classify(t *types.Named) *TypeClass {
	if tc, ok := c.classes.At(t).(*TypeClass); ok {
		return tc
	}

	tc := &TypeClass{
		FmtFormatter:  c.HasMethod(t, MethodFormat),
		FmtStringer:   c.HasMethod(t, MethodString),
		FmtGoStringer: c.HasMethod(t, MethodGoString),
		JSONMarshaler: c.HasMethod(t, MethodMarshalJSON),
		TextMarshaler: c.HasMethod(t, MethodMarshalText),
		PtrOnly:       c.ptrOnlyMethods(t),
	}
	key := QualifiedName(t)
	public := c.public[key]
	tc.Opaque = isOpaqueStruct(t.Underlying(), public)
	tc.StructurallySafe, tc.PublicFields = c.isStructurallySafeNamed(t, public)
	for _, name := range c.revealing[key] {
		if tc.Revealing == nil {
			tc.Revealing = make(map[string]bool)
		}
		tc.Revealing[name] = true
		delete(tc.PtrOnly, name)
		switch name {
		case MethodFormat:
			tc.FmtFormatter = false
		case MethodString:
			tc.FmtStringer = false
		case MethodGoString:
			tc.FmtGoStringer = false
		case MethodMarshalJSON:
			tc.JSONMarshaler = false
		case MethodMarshalText:
			tc.TextMarshaler = false
		}
	}

	c.classes.Set(t, tc)

	if c.debug {
		c.debugClassify(t, tc)
	}

	return tc
}

// isQualifier reports whether t is one of the structurally-protected kinds:
// *Pointer, *Interface, Chan, Func, UnsafePointer,
// or *<non-compound> (*string, *int, *bool, etc.),
// or *TypeParam where the constraint excludes all compound kinds,
// or a named type whose underlying type is one of these.
func (Matcher) isQualifier(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Chan, *types.Signature: // Chan, Func
		return true
	case *types.Basic:
		return u.Kind() == types.UnsafePointer
	case *types.Pointer:
		elem := types.Unalias(u.Elem())
		switch e := elem.(type) {
		case *types.Pointer, *types.Interface, *types.Basic: // **T, *Interface, *<non-compound>
			return true
		case *types.TypeParam: // *TypeParam: safe iff constraint excludes compound kinds
			// Conservative (compound) when the constraint is absent, any, or method-only.
			return !typeElemHasCompoundTerm(e.Constraint())
		case *types.Named:
			// A pointer to a non-compound named type (e.g. *MyString) prints as an address.
			return !isCompoundKind(e)
		}
		return false // *<compound> — pointee is a compound type
	}
	return false
}

// interfaceHasCompoundTerm reports whether any type-set term in iface
// (or its embedded interfaces and unions) is a compound kind (Struct/Slice/Array/Map).
// A method-only interface (including any/interface{}) returns true: its type
// set is unbounded and allows compound types.
func interfaceHasCompoundTerm(iface *types.Interface) bool {
	// No type elements: type set is unconstrained — any type allowed, incl. compound.
	if iface.IsMethodSet() {
		return true
	}
	for etyp := range iface.EmbeddedTypes() {
		if typeElemHasCompoundTerm(etyp) {
			return true
		}
	}
	return false
}

// typeElemHasCompoundTerm reports whether a single embedded type element
// (union, interface, named type, or unknown) contains a compound kind term.
func typeElemHasCompoundTerm(elem types.Type) bool {
	e := types.Unalias(elem)
	switch u := e.(type) {
	case *types.Union:
		for term := range u.Terms() {
			if isCompoundKind(term.Type()) {
				return true
			}
		}
		return false
	case *types.Interface:
		return interfaceHasCompoundTerm(u)
	case *types.Named:
		nested, ok := u.Underlying().(*types.Interface)
		if !ok {
			return true // named non-interface element: conservative
		}
		return interfaceHasCompoundTerm(nested)
	default:
		return true // unknown element kind: conservative
	}
}

// isStructurallySafe reports whether fmt prints every value the type can carry
// as an address or header, so that the type protects its content
// even when ALL of Formatter/Stringer/GoStringer are disabled.
// It must have at least one qualifier.
func (m Matcher) isStructurallySafe(t types.Type, visited map[types.Type]bool) bool {
	safe, protected := m.structural(t, visited)
	return safe && protected
}

// structural reports whether every value t can carry is printed as an address or header (safe)
// and whether t has at least one qualifier (protected).
// A type seen again is neutral, see ARCHITECTURE.md ("Classification of a sensitive type").
func (m Matcher) structural(t types.Type, visited map[types.Type]bool) (safe, protected bool) {
	t = types.Unalias(t)
	if visited[t] {
		return true, false
	}
	visited[t] = true

	if m.isQualifier(t) {
		return true, true
	}
	switch u := t.Underlying().(type) {
	case *types.Struct:
		safe = true
		for f := range u.Fields() {
			s, p := m.structural(f.Type(), visited)
			safe, protected = safe && s, protected || p
		}
		return safe, protected
	case *types.Array:
		if u.Len() == 0 {
			return true, false
		}
		return m.structural(u.Elem(), visited)
	case *types.Slice:
		return m.structural(u.Elem(), visited)
	case *types.Map:
		sk, pk := m.structural(u.Key(), visited)
		sv, pv := m.structural(u.Elem(), visited)
		return sk && sv, pk || pv
	}
	return false, false
}

// isStructurallySafeNamed is [Matcher.isStructurallySafe] for a configured named type,
// ignoring its top-level fields named in public (see Config.Public).
// It also returns the names of the fields which were ignored.
func (m Matcher) isStructurallySafeNamed(t *types.Named, public []string) (bool, []string) {
	st, ok := t.Underlying().(*types.Struct)
	if !ok || len(public) == 0 {
		return m.isStructurallySafe(t.Underlying(), make(map[types.Type]bool)), nil
	}
	visited := map[types.Type]bool{t.Underlying(): true}
	var ignored []string
	safe, protected := true, false
	for f := range st.Fields() {
		if slices.Contains(public, f.Name()) {
			ignored = append(ignored, f.Name())
			continue
		}
		s, p := m.structural(f.Type(), visited)
		safe, protected = safe && s, protected || p
	}
	return safe && protected, ignored
}

// isOpaqueStruct reports whether reflection-based encoders such as encoding/json
// write t empty: it is a struct whose fields are all unexported and none is embedded.
// Fields named in public (see Config.Public) are skipped
// even if they are exported or embedded.
func isOpaqueStruct(t types.Type, public []string) bool {
	st, ok := t.(*types.Struct)
	if !ok {
		return false
	}
	for f := range st.Fields() {
		if slices.Contains(public, f.Name()) {
			continue
		}
		if f.Exported() || f.Embedded() {
			return false
		}
	}
	return true
}

// ptrFmt reports whether *t has a fmt method,
// i.e. whether fmt holding a *t can redact it when the path does not disable the method.
func (c *TypeClass) ptrFmt() bool {
	return c.FmtFormatter || c.FmtStringer || c.FmtGoStringer ||
		c.PtrOnly[MethodFormat] || c.PtrOnly[MethodString] || c.PtrOnly[MethodGoString]
}

// debugClassify prints one classification line to stderr
// unless the same line was already printed.
func (m Matcher) debugClassify(t *types.Named, tc *TypeClass) {
	line := fmt.Sprintf("sensitive type %s: Formatter=%v Stringer=%v GoStringer=%v json.Marshaler=%v encoding.TextMarshaler=%v structurallySafe=%v opaque=%v",
		t,
		tc.FmtFormatter, tc.FmtStringer, tc.FmtGoStringer,
		tc.JSONMarshaler, tc.TextMarshaler, tc.StructurallySafe, tc.Opaque)
	if len(tc.PublicFields) > 0 {
		line += fmt.Sprintf(" publicFields=%v", tc.PublicFields)
	}
	if len(tc.Revealing) > 0 {
		line += fmt.Sprintf(" revealing=%v", slices.Sorted(maps.Keys(tc.Revealing)))
	}
	if _, loaded := m.debugPrinted.LoadOrStore(line, struct{}{}); !loaded {
		log.Print(line)
	}
}

// QualifiedName returns the type name prefixed with the full package path, if it has one.
func QualifiedName(t *types.Named) string {
	if pkg := t.Obj().Pkg(); pkg != nil {
		return pkg.Path() + "." + t.Obj().Name()
	}
	return t.Obj().Name()
}

// isCompoundKind reports whether t is a compound kind
// (Struct/Slice/Array/Map) that fmt dereferences under badVerb at depth 0.
// Non-compound kinds (Pointer, Interface, Chan, Signature, Basic, UnsafePointer)
// always print as address via fmtPointer.
func isCompoundKind(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Struct, *types.Slice, *types.Array, *types.Map:
		return true
	default:
		return false
	}
}
