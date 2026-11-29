package vibecode

import (
	"bytes"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestIsSensitiveNamed(t *testing.T) {
	t.Parallel()

	pkg := types.NewPackage("example.com/secret", "secret")
	obj := types.NewTypeName(token.NoPos, pkg, "Data", nil)
	namedType := types.NewNamed(obj, types.Typ[types.String], nil)

	objOther := types.NewTypeName(
		token.NoPos,
		types.NewPackage("example.com/other", "other"),
		"Other", nil,
	)
	otherType := types.NewNamed(objOther, types.Typ[types.String], nil)

	// Predeclared error type from universe scope has nil Obj().Pkg().
	errorType := types.Universe.Lookup("error").Type()

	// Interface type from the same package.
	iface := types.NewInterfaceType(nil, nil)
	iface.Complete()
	ifaceNamed := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Interface", nil),
		iface,
		nil,
	)

	// Unexported type from the same package.
	unexportedNamed := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "unexported", nil),
		types.NewSlice(types.Typ[types.Int]),
		nil,
	)

	tests := []struct {
		name string
		m    Matcher
		typ  types.Type
		want bool
	}{
		{
			name: "nil_pkg",
			m:    NewMatcher(Config{}),
			typ:  errorType,
			want: false,
		},
		{
			name: "non_matching_package",
			m:    NewMatcher(Config{Packages: []string{"example.com/secret"}}),
			typ:  otherType,
			want: false,
		},
		{
			name: "matching_package",
			m:    NewMatcher(Config{Packages: []string{"example.com/secret"}}),
			typ:  namedType,
			want: true,
		},
		{
			name: "matching_type_name",
			m:    NewMatcher(Config{Types: []PackageType{{Pkg: "example.com/secret", Name: "Data"}}}),
			typ:  namedType,
			want: true,
		},
		{
			name: "interface_from_package_entry",
			m:    NewMatcher(Config{Packages: []string{"example.com/secret"}}),
			typ:  ifaceNamed,
			want: false,
		},
		{
			name: "interface_from_explicit_type_entry",
			m:    NewMatcher(Config{Types: []PackageType{{Pkg: "example.com/secret", Name: "Interface"}}}),
			typ:  ifaceNamed,
			want: true,
		},
		{
			name: "unexported_type_from_package_entry",
			m:    NewMatcher(Config{Packages: []string{"example.com/secret"}}),
			typ:  unexportedNamed,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.m.IsSensitiveNamed(tt.typ)
			if got != tt.want {
				t.Errorf("IsSensitiveNamed(%v) = %v, want %v", tt.typ, got, tt.want)
			}
		})
	}
}

// TestIsQualifier covers all qualifier and non-qualifier kinds.
func TestIsQualifier(t *testing.T) {
	t.Parallel()

	pkg := types.NewPackage("test", "test")

	// Construct named types used for named-wrapper-over-qualifier tests.
	namedPtr := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Np", nil),
		types.NewPointer(types.Typ[types.Int]),
		nil,
	)
	iface := types.NewInterfaceType(nil, nil)
	namedIface := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Ni", nil),
		iface,
		nil,
	)
	iface.Complete()
	namedFunc := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Nf", nil),
		types.NewSignatureType(nil, nil, nil, nil, nil, false),
		nil,
	)
	namedChan := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Nc", nil),
		types.NewChan(types.SendRecv, types.Typ[types.Int]),
		nil,
	)
	namedUnsafePtr := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Nup", nil),
		types.Typ[types.UnsafePointer],
		nil,
	)
	namedStruct := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Ns", nil),
		types.NewStruct(nil, nil),
		nil,
	)

	namedPtrCompound := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Npc", nil),
		types.NewPointer(types.NewStruct(nil, nil)),
		nil,
	)

	namedString := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Nstr", nil),
		types.Typ[types.String],
		nil,
	)
	namedInt := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Nint", nil),
		types.Typ[types.Int],
		nil,
	)

	// Empty interface type for *interface{} test.
	emptyIface := types.NewInterfaceType(nil, nil)
	emptyIface.Complete()

	tests := []struct {
		name string
		typ  types.Type
		want bool
		plan string
	}{
		// Qualifiers
		{name: "**T", typ: types.NewPointer(types.NewPointer(types.Typ[types.String])), want: true, plan: "*Pointer→*Pointer"},
		{name: "*interface{}", typ: types.NewPointer(emptyIface), want: true, plan: "*Pointer→*Interface"},
		{name: "*string", typ: types.NewPointer(types.Typ[types.String]), want: true, plan: "*Pointer→*Basic"},
		{name: "*int", typ: types.NewPointer(types.Typ[types.Int]), want: true, plan: "*Pointer→*Basic"},
		{name: "*bool", typ: types.NewPointer(types.Typ[types.Bool]), want: true, plan: "*Pointer→*Basic"},
		{name: "chan T", typ: types.NewChan(types.SendRecv, types.Typ[types.String]), want: true, plan: "Chan"},
		{name: "func()", typ: types.NewSignatureType(nil, nil, nil, nil, nil, false), want: true, plan: "Signature"},
		{name: "unsafe.Pointer", typ: types.Typ[types.UnsafePointer], want: true, plan: "UnsafePointer"},
		// Named wrapper over qualifier (*Pointer→*Named→qualifier-underlying)
		{name: "*Np (underlying *int)", typ: types.NewPointer(namedPtr), want: true, plan: "*Pointer→*Named→*Pointer"},
		{name: "*Ni (underlying *interface{})", typ: types.NewPointer(namedIface), want: true, plan: "*Pointer→*Named→*Interface"},
		{name: "*Nf (underlying func())", typ: types.NewPointer(namedFunc), want: true, plan: "*Pointer→*Named→*Signature"},
		{name: "*Nc (underlying chan int)", typ: types.NewPointer(namedChan), want: true, plan: "*Pointer→*Named→*Chan"},
		{name: "*Nup (underlying unsafe.Pointer)", typ: types.NewPointer(namedUnsafePtr), want: true, plan: "*Pointer→*Named→*UnsafePointer"},
		{name: "*Nstr (underlying string)", typ: types.NewPointer(namedString), want: true, plan: "*Pointer→*Named→*Basic (non-compound prints as address)"},
		{name: "*Nint (underlying int)", typ: types.NewPointer(namedInt), want: true, plan: "*Pointer→*Named→*Basic (non-compound prints as address)"},
		// Named types whose underlying type is a qualifier (not behind a pointer)
		{name: "Np (underlying *int)", typ: namedPtr, want: true, plan: "named→*Pointer"},
		{name: "Nf (underlying func())", typ: namedFunc, want: true, plan: "named→Signature"},
		{name: "Nc (underlying chan int)", typ: namedChan, want: true, plan: "named→Chan"},
		{name: "Nup (underlying unsafe.Pointer)", typ: namedUnsafePtr, want: true, plan: "named→UnsafePointer"},
		// Non-qualifiers
		{name: "*[]byte (compound)", typ: types.NewPointer(types.NewSlice(types.Typ[types.Uint8])), want: false, plan: "*Pointer→*<compound> — *[]byte is NOT a qualifier"},
		{name: "*struct{} (compound)", typ: types.NewPointer(types.NewStruct(nil, nil)), want: false, plan: "*Pointer→*<compound>"},
		{name: "*[]int (compound)", typ: types.NewPointer(types.NewSlice(types.Typ[types.Int])), want: false, plan: "*Pointer→*<compound>"},
		{name: "*map[int]int (compound)", typ: types.NewPointer(types.NewMap(types.Typ[types.Int], types.Typ[types.Int])), want: false, plan: "*Pointer→*<compound>"},
		{name: "struct{} (not a pointer)", typ: types.NewStruct(nil, nil), want: false, plan: "non-pointer → false (default)"},
		{name: "*Ns (underlying struct{})", typ: types.NewPointer(namedStruct), want: false, plan: "*Pointer→*Named→default (underlying struct) — named wrapper over non-qualifier"},
		{name: "Ns (underlying struct{})", typ: namedStruct, want: false, plan: "named→struct is not a qualifier"},
		{name: "Npc (underlying *struct{})", typ: namedPtrCompound, want: false, plan: "named→*Pointer→*<compound>"},
	}

	m := NewMatcher(Config{})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := m.isQualifier(tt.typ)
			if got != tt.want {
				t.Errorf("isQualifier(%v) = %v, want %v (plan: %s)", tt.typ, got, tt.want, tt.plan)
			}
		})
	}
}

// TestIsStructurallySafe covers the isStructurallySafe function cases.
func TestIsStructurallySafe(t *testing.T) {
	t.Parallel()

	pkg := types.NewPackage("test", "test")

	// Named struct with qualifier: type R struct{ pp **int }
	namedStructQual := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "R", nil),
		types.NewStruct(
			[]*types.Var{
				types.NewField(token.NoPos, pkg, "pp", types.NewPointer(types.NewPointer(types.Typ[types.Int])), false),
			},
			nil,
		),
		nil,
	)

	// Wrapper type for named-wrapper recursion (Handle[string] shape):
	// type Inner struct{ value *int }
	innerNamed := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Inner", nil),
		types.NewStruct(
			[]*types.Var{
				types.NewField(token.NoPos, pkg, "value", types.NewPointer(types.Typ[types.Int]), false),
			},
			nil,
		),
		nil,
	)

	// Recursive type cycle: type Node struct{ self Node; p **int }
	// Must use SetUnderlying after creation because the struct references Node itself.
	nodeNamed := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Node", nil),
		nil, nil,
	)
	nodeStruct := types.NewStruct(
		[]*types.Var{
			types.NewField(token.NoPos, pkg, "self", nodeNamed, false),
			types.NewField(token.NoPos, pkg, "p", types.NewPointer(types.NewPointer(types.Typ[types.Int])), false),
		},
		nil,
	)
	nodeNamed.SetUnderlying(nodeStruct)

	ppInt := types.NewPointer(types.NewPointer(types.Typ[types.Int]))
	structOf := func(ft types.Type) *types.Struct {
		return types.NewStruct([]*types.Var{types.NewField(token.NoPos, pkg, "f", ft, false)}, nil)
	}
	namedFunc := types.NewNamed(
		types.NewTypeName(token.NoPos, pkg, "Nf", nil),
		types.NewSignatureType(nil, nil, nil, nil, nil, false),
		nil,
	)

	structOf2 := func(a, b types.Type) *types.Struct {
		return types.NewStruct([]*types.Var{
			types.NewField(token.NoPos, pkg, "a", a, false),
			types.NewField(token.NoPos, pkg, "b", b, false),
		}, nil)
	}
	funcT := types.NewSignatureType(nil, nil, nil, nil, nil, false)

	// type N struct{ next []N; pp **int }
	recSlice := types.NewNamed(types.NewTypeName(token.NoPos, pkg, "N", nil), nil, nil)
	recSlice.SetUnderlying(structOf2(types.NewSlice(recSlice), ppInt))
	// type M struct{ next []M; s string }
	recSliceUnprotected := types.NewNamed(types.NewTypeName(token.NoPos, pkg, "M", nil), nil, nil)
	recSliceUnprotected.SetUnderlying(structOf2(types.NewSlice(recSliceUnprotected), types.Typ[types.String]))

	m := NewMatcher(Config{})
	tests := []struct {
		name string
		typ  types.Type
		want bool
		plan string
	}{
		{
			name: "plain_struct_with_qualifier",
			typ: types.NewStruct(
				[]*types.Var{
					types.NewField(token.NoPos, pkg, "p", types.NewPointer(types.NewPointer(types.Typ[types.Int])), false),
				},
				nil,
			),
			want: true,
			plan: "struct field **int is a qualifier → true",
		},
		{
			name: "plain_struct_only_non_qualifier",
			typ: types.NewStruct(
				[]*types.Var{
					types.NewField(token.NoPos, pkg, "s", types.NewSlice(types.Typ[types.Int]), false),
				},
				nil,
			),
			want: false,
			plan: "struct field []int is NOT a qualifier → false",
		},
		{
			name: "named_struct_with_qualifier",
			typ:  namedStructQual,
			want: true,
			plan: "named struct (*types.Named case) → recurse into underlying → qualifier field → true",
		},
		{
			name: "named_wrapper_recursion_handle_shape",
			typ: types.NewStruct(
				[]*types.Var{
					types.NewField(token.NoPos, pkg, "h", innerNamed, false),
				},
				nil,
			),
			want: true,
			plan: "struct field is named wrapper Inner with *int qualifier inside → recurse through named field → true (Handle[string] shape)",
		},
		{
			name: "recursive_type_cycle",
			typ:  nodeNamed,
			want: true,
			plan: "named with self-referencing struct field → visited cycle-break prevents infinite loop → true via **int qualifier",
		},
		{
			name: "nested_anonymous_struct",
			typ:  structOf(structOf(ppInt)),
			want: true,
			plan: "struct{ v struct{ pp **int } } → recurse into anonymous struct field → true",
		},
		{
			name: "array_of_qualifier",
			typ:  structOf(types.NewArray(ppInt, 1)),
			want: true,
			plan: "struct{ a [1]**int } → recurse into array element → true",
		},
		{
			name: "slice_of_qualifier",
			typ:  structOf(types.NewSlice(ppInt)),
			want: true,
			plan: "struct{ s []**int } → recurse into slice element → true",
		},
		{
			name: "map_value_qualifier",
			typ:  structOf(types.NewMap(types.Typ[types.String], ppInt)),
			want: false,
			plan: "struct{ m map[string]**int } → the key is printed as is → false",
		},
		{
			name: "map_key_qualifier",
			typ:  structOf(types.NewMap(ppInt, types.Typ[types.String])),
			want: false,
			plan: "struct{ m map[**int]string } → the value is printed as is → false",
		},
		{
			name: "map_both_qualifiers",
			typ:  structOf(types.NewMap(ppInt, types.NewPointer(types.NewPointer(types.Typ[types.Int])))),
			want: true,
			plan: "struct{ m map[**int]**int } → both key and value are protected → true",
		},
		{
			name: "named_func_field",
			typ:  structOf(namedFunc),
			want: true,
			plan: "struct{ f Nf } with Nf a named func() → named qualifier → true",
		},
		{
			name: "array_of_pointer_to_compound",
			typ:  structOf(types.NewArray(types.NewPointer(types.NewStruct(nil, nil)), 1)),
			want: false,
			plan: "struct{ a [1]*struct{} } → *<compound> is not a qualifier → false",
		},
		{
			name: "map_without_qualifier",
			typ:  structOf(types.NewMap(types.Typ[types.String], types.Typ[types.Int])),
			want: false,
			plan: "struct{ m map[string]int } → false",
		},
		{
			name: "zero_array_of_func",
			typ:  structOf(types.NewArray(types.NewSignatureType(nil, nil, nil, nil, nil, false), 0)),
			want: false,
			plan: "struct{ a [0]func() } → zero-length array holds no value → false",
		},
		{
			name: "zero_array_of_qualifier",
			typ:  structOf(types.NewArray(ppInt, 0)),
			want: false,
			plan: "struct{ a [0]**int } → zero-length array holds no value → false",
		},
		{
			name: "zero_array_of_named_func",
			typ:  structOf(types.NewArray(namedFunc, 0)),
			want: false,
			plan: "struct{ a [0]Nf } → zero-length array holds no value → false",
		},
		{
			name: "non_empty_array_of_zero_array",
			typ:  structOf(types.NewArray(types.NewArray(ppInt, 0), 1)),
			want: false,
			plan: "struct{ a [1][0]**int } → inner zero-length array holds no value → false",
		},
		{
			name: "not_comparable_idiom",
			typ: types.NewStruct(
				[]*types.Var{
					types.NewField(token.NoPos, pkg, "_",
						types.NewArray(types.NewSignatureType(nil, nil, nil, nil, nil, false), 0), false),
					types.NewField(token.NoPos, pkg, "value", types.Typ[types.String], false),
				},
				nil,
			),
			want: false,
			plan: "struct{ _ [0]func(); value string } (gophers.dev/go-conceal shape) → false",
		},
		{
			name: "qualifier_and_basic",
			typ:  structOf2(ppInt, types.Typ[types.Int]),
			want: false,
			plan: "struct{ pp **int; aux int } → aux is printed as is → false",
		},
		{
			name: "qualifier_and_func_callback",
			typ:  structOf2(types.Typ[types.String], funcT),
			want: false,
			plan: "struct{ value string; onRead func() } (MySecret shape) → value is printed as is → false",
		},
		{
			name: "zero_array_and_qualifier",
			typ:  structOf2(types.NewArray(funcT, 0), ppInt),
			want: true,
			plan: "struct{ _ [0]func(); pp **int } (powerman/sensitive.Ref shape) → true",
		},
		{
			name: "two_single_ptrs",
			typ: structOf2(
				types.NewPointer(types.Typ[types.String]),
				types.NewPointer(types.Typ[types.String]),
			),
			want: true,
			plan: "struct{ v *string; r *string } (rsjethani/secret shape) → true",
		},
		{
			name: "empty_struct",
			typ:  types.NewStruct(nil, nil),
			want: false,
			plan: "struct{} → nothing is protected → false",
		},
		{
			name: "empty_struct_and_qualifier",
			typ:  structOf2(types.NewStruct(nil, nil), ppInt),
			want: true,
			plan: "struct{ _ struct{}; pp **int } → empty struct is neutral → true",
		},
		{
			name: "qualifier_and_interface",
			typ:  structOf2(ppInt, types.NewInterfaceType(nil, nil).Complete()),
			want: false,
			plan: "struct{ pp **int; meta any } → interface may hold anything → false",
		},
		{
			name: "recursive_via_slice",
			typ:  recSlice,
			want: true,
			plan: "type N struct{ next []N; pp **int } → recursion is neutral → true",
		},
		{
			name: "recursive_via_slice_unprotected",
			typ:  recSliceUnprotected,
			want: false,
			plan: "type M struct{ next []M; s string } → s is printed as is → false",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			visited := make(map[types.Type]bool)
			got := m.isStructurallySafe(tt.typ, visited)
			if got != tt.want {
				t.Errorf("isStructurallySafe(%v) = %v, want %v (plan: %s)", tt.typ, got, tt.want, tt.plan)
			}
		})
	}
}

// TestDebugFlag verifies that -debug-types outputs classification details
// when enabled and produces no output when disabled.
func TestDebugFlag(t *testing.T) {
	t.Parallel()

	testPkg := types.NewPackage("example.com/secret", "secret")
	named := types.NewNamed(
		types.NewTypeName(token.NoPos, testPkg, "Secret", nil),
		types.NewStruct(nil, nil),
		nil,
	)
	// Add a Format method so classify sets fmtFormatter = true.
	recv := types.NewVar(token.NoPos, testPkg, "", named)
	params := types.NewTuple(
		types.NewVar(token.NoPos, nil, "s", fmtStateType),
		types.NewVar(token.NoPos, nil, "v", types.Typ[types.Rune]),
	)
	formatFunc := types.NewFunc(
		token.NoPos, testPkg, "Format",
		types.NewSignatureType(recv, nil, nil, params, nil, false),
	)
	named.AddMethod(formatFunc)

	// Verify classification output appears when debug flag is enabled.
	var bufTrue bytes.Buffer
	log.SetOutput(&bufTrue)
	cTrue := NewChecker(NewMatcher(Config{DebugTypes: true, Types: []PackageType{{Pkg: "example.com/secret", Name: "Secret"}}}))
	cTrue.Classify(named)
	log.SetOutput(os.Stderr)

	output := bufTrue.String()
	if output == "" {
		t.Fatal("debug output expected when debug=true but got empty")
	}
	for _, want := range []string{
		"sensitive type",
		"example.com/secret.Secret",
		"Formatter=true",
		"Stringer=",
		"GoStringer=",
		"json.Marshaler=",
		"encoding.TextMarshaler=",
		"structurallySafe=",
		"opaque=",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("debug output should contain %q, got:\n%s", want, output)
		}
	}

	// Verify no output appears when debug flag is disabled.
	var bufFalse bytes.Buffer
	log.SetOutput(&bufFalse)
	cFalse := NewChecker(NewMatcher(Config{DebugTypes: false, Types: []PackageType{{Pkg: "example.com/secret", Name: "Secret"}}}))
	cFalse.Classify(named)
	log.SetOutput(os.Stderr)

	if bufFalse.Len() > 0 {
		t.Errorf("expected no debug output when debug=false, got:\n%s", bufFalse.String())
	}
}

// TestDebugDedup verifies that classify prints at most one debug line per
// logical type, even when called with different *types.Named objects
// representing the same type (which happens when the same type is analyzed
// in different packages, each with its own *types.Named pointer).
//
//nolint:paralleltest // Redirects the global log output, cannot run in parallel.
func TestDebugDedup(t *testing.T) {
	testPkg := types.NewPackage("example.com/testdedup", "testdedup")

	// Create a named type to classify.
	named := types.NewNamed(
		types.NewTypeName(token.NoPos, testPkg, "MyType", nil),
		types.NewStruct(nil, nil),
		nil,
	)
	recv := types.NewVar(token.NoPos, testPkg, "", named)
	named.AddMethod(types.NewFunc(
		token.NoPos, testPkg, "Format",
		types.NewSignatureType(recv, nil, nil,
			types.NewTuple(
				types.NewVar(token.NoPos, nil, "s", fmtStateType),
				types.NewVar(token.NoPos, nil, "v", types.Typ[types.Rune]),
			), nil, false,
		),
	))

	// Create a second *types.Named with the same package and type name
	// (simulating the same type from a different package's type-checker).
	namedOther := types.NewNamed(
		types.NewTypeName(token.NoPos, testPkg, "MyType", nil),
		types.NewStruct(nil, nil),
		nil,
	)
	recvOther := types.NewVar(token.NoPos, testPkg, "", namedOther)
	namedOther.AddMethod(types.NewFunc(
		token.NoPos, testPkg, "Format",
		types.NewSignatureType(recvOther, nil, nil,
			types.NewTuple(
				types.NewVar(token.NoPos, nil, "s", fmtStateType),
				types.NewVar(token.NoPos, nil, "v", types.Typ[types.Rune]),
			), nil, false,
		),
	))

	// Collect debug output from two classify calls with different *types.Named.
	var buf bytes.Buffer
	log.SetOutput(&buf)
	c := NewChecker(NewMatcher(Config{DebugTypes: true, Types: []PackageType{{Pkg: "example.com/testdedup", Name: "MyType"}}}))

	tc1 := c.Classify(named)
	tc2 := c.Classify(namedOther)

	log.SetOutput(os.Stderr)

	// Verify both calls returned correct classification.
	for i, tc := range []*TypeClass{tc1, tc2} {
		if !tc.FmtFormatter {
			t.Errorf("classify call %d: expected Formatter=true, got false", i+1)
		}
	}

	// Verify only one debug line was printed, not two.
	output := strings.TrimSpace(buf.String())
	lines := strings.Split(output, "\n")
	var debugLines int
	for _, line := range lines {
		if strings.Contains(line, "sensitive type") {
			debugLines++
		}
	}
	if debugLines != 1 {
		t.Errorf("expected exactly 1 debug line, got %d\nfull output:\n%s", debugLines, output)
	}
}

// TestDebugDedupInstances verifies that instances of one generic type
// with different classification are both printed,
// because structurallySafe depends on the type arguments.
//
//nolint:paralleltest // Redirects the global log output, cannot run in parallel.
func TestDebugDedupInstances(t *testing.T) {
	pkg := types.NewPackage("example.com/testgeneric", "testgeneric")
	tp := types.NewTypeParam(
		types.NewTypeName(token.NoPos, pkg, "T", nil),
		types.NewInterfaceType(nil, nil),
	)
	gen := types.NewNamed(types.NewTypeName(token.NoPos, pkg, "H", nil), nil, nil)
	gen.SetTypeParams([]*types.TypeParam{tp})
	gen.SetUnderlying(types.NewStruct([]*types.Var{
		types.NewField(token.NoPos, pkg, "p", types.NewPointer(tp), false),
	}, nil))

	strInst, err := types.Instantiate(nil, gen, []types.Type{types.Typ[types.String]}, true)
	if err != nil {
		t.Fatal(err)
	}
	structInst, err := types.Instantiate(nil, gen, []types.Type{types.NewStruct(nil, nil)}, true)
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	c := NewChecker(NewMatcher(Config{DebugTypes: true, Types: []PackageType{{Pkg: "example.com/testgeneric", Name: "H"}}}))

	c.Classify(strInst.(*types.Named))
	c.Classify(structInst.(*types.Named))

	output := buf.String()
	for _, want := range []string{
		"example.com/testgeneric.H[string]: ",
		"structurallySafe=true",
		"structurallySafe=false",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("debug output should contain %q, got:\n%s", want, output)
		}
	}
	if lines := strings.Count(output, "sensitive type"); lines != 2 {
		t.Errorf("expected 2 debug lines, got %d\nfull output:\n%s", lines, output)
	}
}

// fmtStateType is a stand-in for fmt.State.
// hasMethod recognizes it by package path and name only, so no real fmt import is needed.
var fmtStateType = types.NewNamed(
	types.NewTypeName(token.NoPos, types.NewPackage("fmt", "fmt"), "State", nil),
	types.NewInterfaceType(nil, nil),
	nil,
)

// TestHasMethod verifies that hasMethod accepts only methods with the signature
// of the corresponding fmt/encoding interface method
// and only those in the method set of the given type.
func TestHasMethod(t *testing.T) {
	t.Parallel()

	const src = `package p

import "fmt"

type Good string

func (Good) Format(fmt.State, rune)      {}
func (Good) String() string              { return "" }
func (Good) GoString() string            { return "" }
func (Good) MarshalJSON() ([]byte, error) { return nil, nil }
func (Good) MarshalText() ([]byte, error) { return nil, nil }

type Decoy string

func (Decoy) Format(int)                     {}
func (Decoy) String() int                    { return 0 }
func (Decoy) GoString() (string, error)      { return "", nil }
func (Decoy) MarshalJSON() []byte            { return nil }
func (Decoy) MarshalText() (string, error)   { return "", nil }

type DecoyArgs string

func (DecoyArgs) Format(fmt.State, int)       {}
func (DecoyArgs) String(int) string           { return "" }
func (DecoyArgs) GoString(...int) string      { return "" }
func (DecoyArgs) MarshalJSON(int) ([]byte, error) { return nil, nil }
func (DecoyArgs) MarshalText() ([]byte, int, error) { return nil, 0, nil }

type Named string
type MyBytes []byte

func (Named) String() Named                  { return "" }
func (Named) MarshalJSON() (MyBytes, error)  { return nil, nil }
func (Named) Format(fmt.State, ...rune)      {}

type PtrRecv string

func (*PtrRecv) Format(fmt.State, rune)      {}
func (*PtrRecv) String() string              { return "" }
func (*PtrRecv) GoString() string            { return "" }
func (*PtrRecv) MarshalJSON() ([]byte, error) { return nil, nil }
func (*PtrRecv) MarshalText() ([]byte, error) { return nil, nil }

type Promoted struct{ Good }

type PromotedPtr struct{ *PtrRecv }

type PromotedFromPtrEmbed struct{ PtrRecv }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	pkg, err := conf.Check("p", fset, []*ast.File{file}, nil)
	if err != nil {
		t.Fatal(err)
	}

	methods := []string{"Format", "String", "GoString", "MarshalJSON", "MarshalText"}
	tests := []struct {
		typ  string
		ptr  bool
		want bool
	}{
		{"Good", false, true},
		{"Good", true, true},
		{"Decoy", false, false},
		{"Decoy", true, false},
		{"DecoyArgs", false, false},
		{"Named", false, false},
		// Methods declared on *T are not in the method set of T.
		{"PtrRecv", false, false},
		{"PtrRecv", true, true},
		// Promoted value-receiver methods are in the method set of both.
		{"Promoted", false, true},
		{"Promoted", true, true},
		// Promoted through an embedded *T: both T and *T get the methods.
		{"PromotedPtr", false, true},
		// Promoted through an embedded T with pointer receivers: only *outer has them.
		{"PromotedFromPtrEmbed", false, false},
		{"PromotedFromPtrEmbed", true, true},
	}

	c := NewChecker(NewMatcher(Config{}))
	for _, tt := range tests {
		typ := pkg.Scope().Lookup(tt.typ).Type()
		if tt.ptr {
			typ = types.NewPointer(typ)
		}
		for _, name := range methods {
			t.Run(typ.String()+"/"+name, func(t *testing.T) {
				t.Parallel()
				if got := c.HasMethod(typ, name); got != tt.want {
					t.Errorf("hasMethod(%v, %q) = %v, want %v", typ, name, got, tt.want)
				}
			})
		}
	}
}

// TestClassifyStructuralPublic verifies that classify ignores the fields listed in Config.Public
// in the structural check of that type only.
func TestClassifyStructuralPublic(t *testing.T) {
	t.Parallel()

	pkg := types.NewPackage("example.com/testcamo", "testcamo")
	newType := func(name, field string) *types.Named {
		return types.NewNamed(
			types.NewTypeName(token.NoPos, pkg, name, nil),
			types.NewStruct([]*types.Var{
				types.NewField(token.NoPos, pkg, "_", types.Typ[types.UnsafePointer], false),
				types.NewField(token.NoPos, pkg, field, types.Typ[types.Uint64], false),
			}, nil),
			nil,
		)
	}

	tests := []struct {
		name        string
		typ         *types.Named
		wantSafe    bool
		wantIgnored []string
	}{
		{"listed", newType("Secret", "hash"), true, []string{"hash"}},
		{"unlisted", newType("Unlisted", "hash"), false, nil},
		{"listed field missing", newType("Missing", "hash"), false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c := NewChecker(NewMatcher(Config{Public: map[string][]string{
				"example.com/testcamo.Secret":  {"hash"},
				"example.com/testcamo.Missing": {"nosuch"},
			}}))
			tc := c.Classify(tt.typ)
			if tc.StructurallySafe != tt.wantSafe || !slices.Equal(tc.PublicFields, tt.wantIgnored) {
				t.Errorf("classify() = structurallySafe %v, publicFields %v, want %v, %v",
					tc.StructurallySafe, tc.PublicFields, tt.wantSafe, tt.wantIgnored)
			}
		})
	}
}

// TestIsOpaqueStruct covers the shapes encoding/json writes empty or not.
func TestIsOpaqueStruct(t *testing.T) {
	t.Parallel()

	pkg := types.NewPackage("test", "test")
	str := types.Typ[types.String]
	field := func(name string, embedded bool) *types.Var {
		return types.NewField(token.NoPos, pkg, name, str, embedded)
	}
	structOf := func(fields ...*types.Var) types.Type { return types.NewStruct(fields, nil) }

	tests := []struct {
		name string
		typ  types.Type
		want bool
	}{
		{"empty_struct", structOf(), true},
		{"unexported", structOf(field("value", false)), true},
		{"blank_and_unexported", structOf(field("_", false), field("value", false)), true},
		{"exported", structOf(field("Value", false)), false},
		{"exported_among_unexported", structOf(field("value", false), field("Value", false)), false},
		{"embedded_unexported_type", structOf(field("embedded", true)), false},
		{"named_string", str, false},
		{"pointer", types.NewPointer(structOf()), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := isOpaqueStruct(tt.typ, nil); got != tt.want {
				t.Errorf("isOpaqueStruct(%v, nil) = %v, want %v", tt.typ, got, tt.want)
			}
		})
	}
}

// TestClassifyOpaquePublic verifies that classify ignores public fields
// in the opaque check even if they are exported or embedded.
func TestClassifyOpaquePublic(t *testing.T) {
	t.Parallel()

	pkg := types.NewPackage("example.com/a", "a")
	str := types.Typ[types.String]
	typ := types.NewNamed(types.NewTypeName(token.NoPos, pkg, "T", nil),
		types.NewStruct([]*types.Var{
			types.NewField(token.NoPos, pkg, "ID", str, false),
			types.NewField(token.NoPos, pkg, "value", str, false),
		}, nil), nil)

	tests := []struct {
		name   string
		public []string
		want   bool
	}{
		{"not declared", nil, false},
		{"declared", []string{"ID"}, true},
		{"declared field missing", []string{"Name"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := NewMatcher(Config{Public: map[string][]string{"example.com/a.T": tt.public}})
			if got := NewChecker(m).Classify(typ).Opaque; got != tt.want {
				t.Errorf("Classify().Opaque = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestMethodShapeKnowsAllMethods verifies that methodShape knows every method name
// the analyzer uses, so a typo cannot silently turn a check off.
func TestMethodShapeKnowsAllMethods(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		MethodFormat, MethodString, MethodError, MethodGoString, MethodMarshalJSON, MethodMarshalText,
	} {
		if shape, ok := methodShape(name); !ok || shape == nil {
			t.Errorf("methodShape(%q) is unknown", name)
		}
	}
	if _, ok := methodShape("Unknown"); ok {
		t.Error("methodShape(\"Unknown\") is known")
	}
}

func TestNewMatcherDuplicates(t *testing.T) {
	t.Parallel()

	pt := PackageType{Pkg: "example.com/secret", Name: "Secret"}
	once := NewMatcher(Config{Packages: []string{"example.com/lib"}, Types: []PackageType{pt}})
	twice := NewMatcher(Config{
		Packages: []string{"example.com/lib", "example.com/lib"},
		Types:    []PackageType{pt, pt},
	})
	if len(twice.packages) != len(once.packages) || len(twice.types) != len(once.types) {
		t.Errorf("duplicates grew the set: got %d packages, %d types, want %d, %d",
			len(twice.packages), len(twice.types), len(once.packages), len(once.types))
	}
}

func TestParseTypeEntry(t *testing.T) {
	t.Parallel()

	tests := []struct {
		entry    string
		wantPkg  string
		wantName string
		wantOK   bool
	}{
		{"a/b.T", "a/b", "T", true},
		{"gopkg.in/yaml.v3", "", "", false},
		{"a/b.t", "", "", false},
		{".T", "", "", false},
		{"T", "", "", false},
		{"a/b.1T", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			t.Parallel()
			pkg, name, ok := ParseTypeEntry(tt.entry)
			if pkg != tt.wantPkg || name != tt.wantName || ok != tt.wantOK {
				t.Errorf("ParseTypeEntry(%q) = %q, %q, %v, want %q, %q, %v",
					tt.entry, pkg, name, ok, tt.wantPkg, tt.wantName, tt.wantOK)
			}
		})
	}
}
