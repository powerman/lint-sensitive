// Package vibetest has the test support shared by the tests of the analyzers:
// the fake types of testdata and the data about them.
package vibetest

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/powerman/lint-sensitive/internal/vibecode"
)

// The fake test types have no real import path, but they emulate known types.
var (
	revealing = map[string][]string{ // Const.
		"fakeconceal.Text":              {vibecode.MethodMarshalText},
		"fakesensitive.RevealingString": {vibecode.MethodString},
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

// TestData returns the directory of the test packages (testdata/src of internal/vibecode),
// which all the analyzers share, because they use the same fake types.
// It must be called from a test of a direct subpackage of internal/vibecode.
func TestData(tb testing.TB) string {
	tb.Helper()

	dir, err := filepath.Abs(filepath.Join("..", "testdata"))
	if err != nil {
		tb.Fatal(err)
	}
	return dir
}

// Matcher returns the matcher of the fake types with the fake data about them.
// An entry is an import path (every exported type of the package)
// or "import/path.TypeName" (only that type).
func Matcher(entries ...string) vibecode.Matcher {
	cfg := vibecode.Config{Public: Public(), Revealing: Revealing()}
	for _, e := range entries {
		if pkg, name, ok := vibecode.ParseTypeEntry(e); ok {
			cfg.Types = append(cfg.Types, vibecode.PackageType{Pkg: pkg, Name: name})
		} else {
			cfg.Packages = append(cfg.Packages, e)
		}
	}
	return vibecode.NewMatcher(cfg)
}
