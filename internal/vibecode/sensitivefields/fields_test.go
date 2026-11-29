package sensitivefields_test

import (
	"go/ast"
	"go/token"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/powerman/lint-sensitive/internal/vibecode/levelcheck"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivefields"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivetest"
)

// testTypes are the fake sensitive types of the declaration tests.
var testTypes = []string{
	"fakesensitive", "fakeplayground", "fakelogfusc", "fakesecrecy.Secret",
	"fakeconceal.Text", "fakeconceal.Bytes", "fakecamo",
}

// reliabilityTypes are the fake sensitive types of the reliability-level tests:
// testTypes without fakeplayground, which no reliability testdata uses.
var reliabilityTypes = []string{
	"fakesensitive", "fakesecrecy.Secret", "fakelogfusc", "fakeconceal.Text", "fakeconceal.Bytes", "fakecamo",
}

// run runs the analyzer with cfg on the testdata package pkg,
// where the sensitive types are the fake ones listed in types.
func run(
	t *testing.T, types []string, cfg sensitivefields.Config, pkg string,
) []*analysistest.Result {
	t.Helper()

	cfg.Matcher = sensitivetest.Matcher(types...)
	a := sensitivetest.Analyzer(func(pass *analysis.Pass) { sensitivefields.Run(pass, cfg) })
	return analysistest.Run(t, sensitivetest.TestData(t), a, pkg)
}

func TestAnalyzer(t *testing.T) {
	t.Parallel()
	run(t, testTypes, sensitivefields.Config{DetectFields: true}, "fields")
}

// TestRelatedInformation verifies the hops attached to a diagnostic:
// they go from the reported field's type down to the sensitive type,
// each with a resolvable position.
func TestRelatedInformation(t *testing.T) {
	t.Parallel()

	want := map[string][]string{
		// A direct field has only the sensitive type behind it.
		"renamedImport.y": {"sensitive type fakesensitive.String"},
		// Two hops of fields, then the sensitive type.
		"nestedTransitive.inner": {
			`unexported field "secret" of type fakesensitive.String`,
			"sensitive type fakesensitive.String",
		},
		// A pointer is a hop too.
		"StarInnerExported.M": {
			"non-Formatter pointer to fields.inner",
			`unexported field "secret" of type fakesensitive.String`,
			"sensitive type fakesensitive.String",
		},
		// A Formatter pointer which does not fire is not called "non-Formatter".
		"UnexportedPtrFmtWrapper.p": {
			"pointer to fields.ptrFmtWrapper",
			`unexported field "secret" of type fakesensitive.String`,
			"sensitive type fakesensitive.String",
		},
		"exposerField.e": {"sensitive type fields.exposer"},
		// A pointer directly to a sensitive type is a hop too.
		"ptrConcealUnexported.x": {
			"non-Formatter pointer to fakeconceal.Text",
			"sensitive type fakeconceal.Text",
		},
		// A defined pointer type is named in its hop.
		"NamedPtrToConceal.X": {
			"non-Formatter pointer type fields.ptrToConceal to fakeconceal.Text",
			"sensitive type fakeconceal.Text",
		},
	}

	results := run(t, testTypes, sensitivefields.Config{DetectFields: true}, "fields")
	got := make(map[string][]string)
	for _, r := range results {
		fieldAt := make(map[token.Pos]string)
		for _, f := range r.Pass.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				ts, ok := n.(*ast.TypeSpec)
				if !ok {
					return true
				}
				if st, isStruct := ts.Type.(*ast.StructType); isStruct {
					for _, field := range st.Fields.List {
						for _, name := range field.Names {
							fieldAt[name.Pos()] = ts.Name.Name + "." + name.Name
						}
					}
				}
				return true
			})
		}
		for _, d := range r.Diagnostics {
			hops := make([]string, 0, len(d.Related))
			for _, rel := range d.Related {
				if posn := r.Pass.Fset.Position(rel.Pos); !posn.IsValid() {
					t.Errorf("%s: related %q has no valid position", fieldAt[d.Pos], rel.Message)
				}
				hops = append(hops, rel.Message)
			}
			got[fieldAt[d.Pos]] = hops
		}
	}
	for field, hops := range want {
		if !slices.Equal(got[field], hops) {
			t.Errorf("%s: related = %q, want %q", field, got[field], hops)
		}
	}
}

// TestDetectFieldsOff verifies that without DetectFields the analyzer
// reports no declaration diagnostics, but still reports the required levels.
func TestDetectFieldsOff(t *testing.T) {
	t.Parallel()

	run(t, reliabilityTypes, sensitivefields.Config{}, "fields_off")
	run(t, reliabilityTypes, sensitivefields.Config{Levels: levelcheck.Config{MarshalJSON: true}},
		"fields_off_require")
}

// TestSkipTests verifies that with Skip.Tests, diagnostics from _test.go
// files are suppressed while diagnostics from regular files are still reported.
func TestSkipTests(t *testing.T) {
	t.Parallel()

	// skiptests package has a regular file (pkg.go) that should be flagged,
	// and a _test.go file (pkg_test.go) whose diagnostic is suppressed.
	cfg := sensitivefields.Config{Skip: sensitive.Skip{Tests: true}, DetectFields: true}
	run(t, testTypes, cfg, "skiptests")
}

// TestSkipGenerated verifies that with Skip.Generated, diagnostics from
// generated files are suppressed while diagnostics from regular files are
// still reported.
func TestSkipGenerated(t *testing.T) {
	t.Parallel()

	// skipgen package has a regular file (pkg.go) that should be flagged,
	// and a generated file (pkg_generated.go) whose diagnostic is suppressed.
	cfg := sensitivefields.Config{Skip: sensitive.Skip{Generated: true}, DetectFields: true}
	run(t, testTypes, cfg, "skipgen")
}
