package sensitivefields_test

import (
	"go/ast"
	"go/token"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/go/analysis/passes/inspect"

	"github.com/powerman/lint-sensitive/internal/vibecode"
	"github.com/powerman/lint-sensitive/internal/vibecode/levelcheck"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivefields"
	"github.com/powerman/lint-sensitive/internal/vibecode/vibetest"
)

// testTypes are the fake safe types of the declaration tests.
var testTypes = []string{
	"fakesensitive", "fakeplayground", "fakelogfusc", "fakesecrecy.Secret",
	"fakeconceal.Text", "fakeconceal.Bytes", "fakecamo",
}

// reliabilityTypes are the fake safe types of the reliability-level tests:
// testTypes without fakeplayground, which no reliability testdata uses.
var reliabilityTypes = []string{
	"fakesensitive", "fakesecrecy.Secret", "fakelogfusc", "fakeconceal.Text", "fakeconceal.Bytes", "fakecamo",
}

// run runs the analyzer with cfg on the testdata package pkg,
// where the safe types are the fake ones listed in types.
func run(
	t *testing.T, types []string, cfg sensitivefields.Config, pkg string,
) []*analysistest.Result {
	t.Helper()

	cfg.Matcher = vibetest.Matcher(types...)
	a := sensitivefields.New([]*analysis.Analyzer{inspect.Analyzer}, &cfg)
	return analysistest.Run(t, vibetest.TestData(t), a, pkg)
}

func TestAnalyzer(t *testing.T) {
	t.Parallel()
	run(t, testTypes, sensitivefields.Config{DetectFields: true}, "fields")
}

// TestRelatedInformation verifies the hops attached to a diagnostic:
// they go from the reported field's type down to the safe type,
// each with a resolvable position.
func TestRelatedInformation(t *testing.T) {
	t.Parallel()

	want := map[string][]string{
		// A direct field has only the safe type behind it.
		"renamedImport.y": {"safe type fakesensitive.String"},
		// Two hops of fields, then the safe type.
		"nestedTransitive.inner": {
			`unexported field "secret" of type fakesensitive.String`,
			"safe type fakesensitive.String",
		},
		// A pointer is a hop too.
		"StarInnerExported.M": {
			"non-Formatter pointer to fields.inner",
			`unexported field "secret" of type fakesensitive.String`,
			"safe type fakesensitive.String",
		},
		// A Formatter pointer which does not fire is not called "non-Formatter".
		"UnexportedPtrFmtWrapper.p": {
			"pointer to fields.ptrFmtWrapper",
			`unexported field "secret" of type fakesensitive.String`,
			"safe type fakesensitive.String",
		},
		"exposerField.e": {"safe type fields.exposer"},
		// A pointer directly to a safe type is a hop too.
		"ptrConcealUnexported.x": {
			"non-Formatter pointer to fakeconceal.Text",
			"safe type fakeconceal.Text",
		},
		// A defined pointer type is named in its hop.
		"NamedPtrToConceal.X": {
			"non-Formatter pointer type fields.ptrToConceal to fakeconceal.Text",
			"safe type fakeconceal.Text",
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
	cfg := sensitivefields.Config{Skip: vibecode.Skip{Tests: true}, DetectFields: true}
	run(t, testTypes, cfg, "skiptests")
}

// TestSkipGenerated verifies that with Skip.Generated, diagnostics from
// generated files are suppressed while diagnostics from regular files are
// still reported.
func TestSkipGenerated(t *testing.T) {
	t.Parallel()

	// skipgen package has a regular file (pkg.go) that should be flagged,
	// and a generated file (pkg_generated.go) whose diagnostic is suppressed.
	cfg := sensitivefields.Config{Skip: vibecode.Skip{Generated: true}, DetectFields: true}
	run(t, testTypes, cfg, "skipgen")
}
