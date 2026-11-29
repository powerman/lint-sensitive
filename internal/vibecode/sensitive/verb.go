package sensitive

import "go/types"

// Verb is the verb which fmt prints a value with.
// The zero value is anyVerb: the declaration check, which cannot know the verb of the caller,
// assumes the verb which triggers badVerb.
type Verb struct {
	Rune  rune // 0 for anyVerb.
	Sharp bool // The '#' flag, which matters only for 'v'.
}

// String returns the verb as it is written in a format string, e.g. %#v.
func (v Verb) String() string {
	if v.Sharp {
		return "%#" + string(v.Rune)
	}
	return "%" + string(v.Rune)
}

func (v Verb) known() bool { return v.Rune != 0 }

// pointerPrintsAddress reports whether fmt prints a pointer reached below the top level
// as an address under v, instead of calling badVerb which dereferences it.
func (v Verb) pointerPrintsAddress() bool {
	switch v.Rune {
	case 'v', 'p', 'b', 'o', 'd', 'x', 'X':
		return true
	default:
		return false
	}
}

// firesFor reports whether fmt calls a method of a value for the verb v
// (handleMethods), where has tells which fmt methods the value has.
// %w of an error behaves like %v; %w of a value which is not an error is badVerb.
func firesFor(v Verb, has func(method string) bool) bool {
	if v.Rune == 'w' {
		if !has(MethodError) {
			return false
		}
		v.Rune = 'v'
	}
	if has(MethodFormat) {
		return true
	}
	if v.Rune == 'v' && v.Sharp {
		return has(MethodGoString)
	}
	switch v.Rune {
	case 'v', 's', 'x', 'X', 'q':
		return has(MethodError) || has(MethodString)
	default:
		return false
	}
}

// methodsOf returns a predicate for the fmt methods of a value which fmt holds as t.
// The classification of a sensitive type (or a pointer to it) is used as is:
// it drops the revealing methods, which must not count as protection.
func (c *Checker) methodsOf(t types.Type) func(method string) bool {
	ptr := false
	elem := t
	if p, ok := t.(*types.Pointer); ok {
		ptr, elem = true, p.Elem()
	}
	named, ok := c.SensitiveNamed(elem)
	if !ok {
		return func(method string) bool { return c.HasMethod(t, method) }
	}
	cls := c.Classify(named)
	return func(method string) bool {
		switch method {
		case MethodFormat:
			return cls.FmtFormatter || ptr && cls.PtrOnly[method]
		case MethodString:
			return cls.FmtStringer || ptr && cls.PtrOnly[method]
		case MethodGoString:
			return cls.FmtGoStringer || ptr && cls.PtrOnly[method]
		default:
			return c.HasMethod(t, method)
		}
	}
}

// fires reports whether fmt calls a method of a value which it holds as t in the state st.
// With anyVerb only Formatter is certain to fire, because it serves every verb.
func (c *Checker) fires(t types.Type, st printState) bool {
	if st.mode != stateClean {
		return false
	}
	if !st.verb.known() {
		return c.HasMethod(t, MethodFormat)
	}
	return firesFor(st.verb, c.methodsOf(t))
}

// wrapsNonError reports whether a value which fmt holds as t is printed with %w
// while not being an error: handleMethods then calls badVerb for the whole value.
func (c *Checker) wrapsNonError(t types.Type, st printState) bool {
	return st.mode == stateClean && st.verb.Rune == 'w' &&
		!types.IsInterface(t) && !c.methodsOf(t)(MethodError)
}

// LeaksAsArg reports whether fmt exposes the secret of a sensitive type
// when a value of type t is the argument of an operation with the verb v,
// see ARCHITECTURE.md ("The walk").
// The disable factor and the path are described at [Checker.walk].
func (c *Checker) LeaksAsArg(t types.Type, v Verb, path *[]WalkStep) (bool, *DisableFactor) {
	factor := &DisableFactor{}
	t = types.Unalias(t)
	visited := make(map[walkKey]bool)
	clean := printState{mode: stateClean, verb: v}

	switch {
	case v.Rune == 'T' || types.IsInterface(t):
		// The dynamic type of an interface is unknown.
		return false, factor
	case v.Rune == 'p':
		// printArg handles %p before methods: an address, or badVerb for a value without one.
		if printsAddress(t) {
			return false, factor
		}
		return c.walk(t, printState{mode: stateErroring, verb: v}, visited, factor, path), factor
	}
	if p, ok := t.Underlying().(*types.Pointer); ok {
		return c.walkArgPointer(t, p, clean, visited, factor, path), factor
	}
	return c.walk(t, clean, visited, factor, path), factor
}

// walkArgPointer is walk for the pointer type p which is the argument itself (depth 0).
// Unlike a nested pointer, fmt dereferences it for every verb when the pointee is compound,
// and prints the pointee with the same verb at depth 1.
func (c *Checker) walkArgPointer(holder types.Type, p *types.Pointer, st printState,
	visited map[walkKey]bool, factorAt *DisableFactor, path *[]WalkStep,
) bool {
	if c.fires(holder, st) || !isCompoundKind(p.Elem()) {
		return false
	}
	if c.wrapsNonError(holder, st) {
		st.mode = stateErroring
	}
	return c.walk(p.Elem(), st, visited, factorAt, path)
}

// printsAddress reports whether %p prints t as an address.
func printsAddress(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Pointer, *types.Chan, *types.Signature, *types.Map, *types.Slice:
		return true
	case *types.Basic:
		return u.Kind() == types.UnsafePointer
	default:
		return false
	}
}
