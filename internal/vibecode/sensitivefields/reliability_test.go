package sensitivefields_test

import (
	"slices"
	"testing"

	"github.com/powerman/lint-sensitive/internal/vibecode/levelcheck"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivefields"
)

// TestRequireMarshalJSON verifies that -require-marshal-json emits diagnostics
// for sensitive types that lack encoding.TextMarshaler and json.Marshaler.
func TestRequireMarshalJSON(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, sensitivefields.Config{Levels: levelcheck.Config{MarshalJSON: true}}, "reliability_marshal_json")
}

// TestRequireMarshalText verifies that -require-marshal-text emits diagnostics
// for sensitive types that lack encoding.TextMarshaler.
func TestRequireMarshalText(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, sensitivefields.Config{Levels: levelcheck.Config{MarshalText: true}}, "reliability_marshal_text")
}

// TestRequireFormat verifies that -require-format emits diagnostics
// for sensitive types that lack fmt.Formatter and structural protection.
func TestRequireFormat(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, sensitivefields.Config{Levels: levelcheck.Config{Format: true}}, "reliability_format")
}

// TestRequireGoString verifies that -require-gostring emits
// diagnostics for sensitive types that lack fmt.GoStringer, fmt.Formatter,
// and structural protection.
func TestRequireGoString(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, sensitivefields.Config{Levels: levelcheck.Config{GoString: true}}, "reliability_gostring")
}

// TestRequireString verifies that -require-string emits
// diagnostics for sensitive types that lack fmt.Stringer, fmt.Formatter,
// and structural protection.
func TestRequireString(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, sensitivefields.Config{Levels: levelcheck.Config{String: true}}, "reliability_string")
}

// TestNoReliabilityFlags verifies that without any reliability flags,
// no reliability diagnostics are produced for the same code.
func TestNoReliabilityFlags(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, sensitivefields.Config{}, "reliability_none")
}

// TestRequireFormatAlias verifies that -require-format sees a sensitive type
// referenced only through an alias declared in another package.
func TestRequireFormatAlias(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, sensitivefields.Config{Levels: levelcheck.Config{Format: true}}, "reliability_alias")
}

// TestRequireFormatGeneric verifies that instances of one generic sensitive type
// which fail for the same reason are reported once.
func TestRequireFormatGeneric(t *testing.T) {
	t.Parallel()

	types := append(slices.Clone(reliabilityTypes), "reliability_generic.Wrap")
	run(t, types, sensitivefields.Config{Levels: levelcheck.Config{Format: true}}, "reliability_generic")
}

// requireAll is a config with every reliability requirement enabled.
func requireAll() sensitivefields.Config {
	return sensitivefields.Config{Levels: levelcheck.Config{
		MarshalJSON: true,
		MarshalText: true,
		Format:      true,
		GoString:    true,
		String:      true,
	}}
}

// TestRequirePointerForm verifies that a type used only as *T
// is checked by the method set of *T.
func TestRequirePointerForm(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, requireAll(), "reliability_ptr")
}

// TestRequirePointerFormMixed verifies that a value form of a type
// makes it checked by the method set of T.
func TestRequirePointerFormMixed(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, requireAll(), "reliability_ptr_mixed")
}

// TestRequireValueExpr verifies that a type which is never named
// is still checked when the code uses a value of it.
func TestRequireValueExpr(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, requireAll(), "reliability_value_expr")
}

// TestRequireRevealingMethod verifies that a method which outputs the secret
// does not count as protection,
// and that a type used only as *T is checked by the method set of *T.
func TestRequireRevealingMethod(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, requireAll(), "reliability_conceal")
}

// TestRequireDefinedPointerType verifies that a type used through a defined pointer type
// is checked by the method set of T: such a pointer type has no methods.
// A configured sensitive type which is a defined pointer type is checked too.
func TestRequireDefinedPointerType(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, requireAll(), "reliability_named_ptr")
	run(t, reliabilityTypes, requireAll(), "reliability_named_ptr_ext")
	run(t, reliabilityTypes, requireAll(), "reliability_named_ptr_safe")
}

// TestSkipReliability verifies that skip-tests and skip-generated
// also apply to the reliability-level diagnostics:
// references in skipped files are ignored,
// and a type referenced both there and in a regular file is reported in the regular file.
func TestSkipReliability(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  sensitivefields.Config
		pkg  string
	}{
		{"skip-tests", sensitivefields.Config{Skip: sensitive.Skip{Tests: true}}, "skiptests_reliability"},
		{"skip-generated", sensitivefields.Config{Skip: sensitive.Skip{Generated: true}}, "skipgen_reliability"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.cfg.Levels = levelcheck.Config{Format: true}
			run(t, reliabilityTypes, tc.cfg, tc.pkg)
		})
	}
}
