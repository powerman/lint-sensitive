// Package sensitivetest has the test support shared by the tests of the checks:
// the fake types of testdata and the data about them.
package sensitivetest

import (
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/analysis/passes/printf"

	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
)

// The fake test types have no real import path, but they emulate known types.
var (
	revealing = map[string][]string{ // Const.
		"fakeconceal.Text":              {sensitive.MethodMarshalText},
		"fakesensitive.RevealingString": {sensitive.MethodString},
	}

	public = map[string][]string{ // Const.
		"fakecamo.Secret":              {"hash"},
		"example.com/testcamo.Missing": {"nosuch"},
		"example.com/testcamo.Secret":  {"hash"},
	}
)

// Revealing returns a copy of the revealing methods of the fake types.
func Revealing() map[string][]string { return cloneLists(revealing) }

// Public returns a copy of the public fields of the fake types.
func Public() map[string][]string { return cloneLists(public) }

func cloneLists(m map[string][]string) map[string][]string {
	res := make(map[string][]string, len(m))
	for k, v := range m {
		res[k] = slices.Clone(v)
	}
	return res
}

// TestData returns the testdata directory of internal/vibecode,
// whose src holds the test packages which all the checks share,
// because they use the same fake types.
// It must be called from a test of a package in internal/vibecode.
func TestData(tb testing.TB) string {
	tb.Helper()

	dir, err := filepath.Abs(filepath.Join("..", "testdata"))
	if err != nil {
		tb.Fatal(err)
	}
	return dir
}

// Analyzer returns an analyzer which runs only the given check,
// with the prerequisites which the checks need.
func Analyzer(run func(*analysis.Pass)) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     "sensitivetest",
		Doc:      "run one check",
		Requires: []*analysis.Analyzer{inspect.Analyzer, printf.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			run(pass)
			return nil, nil
		},
	}
}

// Matcher returns the matcher of the fake types with the fake data about them.
// The entries are those of [sensitive.Config.AddSensitive].
func Matcher(entries ...string) sensitive.Matcher {
	cfg := sensitive.Config{Public: Public(), Revealing: Revealing()}
	cfg.AddSensitive(entries...)
	return sensitive.NewMatcher(cfg)
}
