package analyzer_test

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/powerman/lint-sensitive/analyzer"
)

// reliabilityTypes is testTypes without fakeplayground, which no reliability testdata uses.
var reliabilityTypes = []string{"fakesensitive", "fakesecrecy.Secret", "fakelogfusc", "fakeconceal.Text", "fakeconceal.Bytes", "fakecamo"}

// testData returns the directory of the test packages, which is shared with the checks.
func testData(t *testing.T) string {
	t.Helper()

	dir, err := filepath.Abs(filepath.Join("..", "internal", "vibecode", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

const testTypes = "fakesensitive,fakeplayground,fakelogfusc,fakesecrecy.Secret,fakeconceal.Text,fakeconceal.Bytes,fakecamo"

// fmtTypes are the sensitive types of the sensitivefmt tests.
const fmtTypes = "fakesensitive.String,fakeconceal.Text,fakestringer"

// flagAnalyzer returns the analyzer of analyzer.NewFromFlags with the given flags set.
func flagAnalyzer(t *testing.T, flags map[string]string) *analysis.Analyzer {
	t.Helper()

	a := analyzer.NewFromFlags()
	for flag, value := range flags {
		err := a.Flags.Set(flag, value)
		if err != nil {
			t.Fatalf("set -%s flag: %v", flag, err)
		}
	}
	return a
}

func TestFieldsAnalyzer(t *testing.T) {
	t.Parallel()
	analysistest.Run(t, testData(t), flagAnalyzer(t, map[string]string{"types": testTypes, "detect-fields": "true"}), "fields")
}

func TestPrintAnalyzer(t *testing.T) {
	t.Parallel()
	analysistest.Run(t, testData(t), flagAnalyzer(t, map[string]string{"types": testTypes}), "printcheck")
}

// runNew runs the analyzer of analyzer.New(cfg) on the testdata package pkg.
func runNew(t *testing.T, cfg analyzer.Config, pkg string) {
	t.Helper()

	a, err := analyzer.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	analysistest.Run(t, testData(t), a, pkg)
}

func TestNewFieldsAnalyzer(t *testing.T) {
	t.Parallel()
	runNew(t, analyzer.Config{Types: strings.Split(testTypes, ","), DetectFields: true}, "fields")
}

func TestNewPrintAnalyzer(t *testing.T) {
	t.Parallel()
	runNew(t, analyzer.Config{Types: strings.Split(testTypes, ",")}, "printcheck")
}

// TestPublicFieldsConfig verifies that a field declared public
// does not break the structural protection and the opacity of its type.
func TestPublicFieldsConfig(t *testing.T) {
	t.Parallel()

	cfg := analyzer.Config{
		Types:              reliabilityTypes,
		DetectFields:       true,
		RequireMarshalJSON: true,
		RequireMarshalText: true,
	}
	t.Run("not declared", func(t *testing.T) {
		t.Parallel()
		runNew(t, cfg, "public_off")
	})
	t.Run("declared", func(t *testing.T) {
		t.Parallel()
		cfg := cfg
		cfg.PublicFields = []string{"fakesensitive.Credential.ID"}
		runNew(t, cfg, "public_on")
	})
}

// TestInvalidPublicFields verifies that a malformed entry is an error of New.
func TestInvalidPublicFields(t *testing.T) {
	t.Parallel()

	_, err := analyzer.New(analyzer.Config{PublicFields: []string{"fakesensitive.Credential"}})
	if err == nil || !strings.Contains(err.Error(), `invalid public field "fakesensitive.Credential"`) {
		t.Errorf("New() error = %v, want invalid public field", err)
	}
}

// TestConfigResolve verifies that Resolve returns a deep copy.
func TestConfigResolve(t *testing.T) {
	t.Parallel()

	cfg := analyzer.Config{Types: []string{"a/b"}, PublicFields: []string{"a/b.T.F"}}
	got, err := cfg.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Types[0], cfg.PublicFields[0] = "c/d", "c/d.T.F"
	if got.Types[0] != "a/b" || got.PublicFields[0] != "a/b.T.F" {
		t.Errorf("Resolve() result shares the slices of Config: %+v", got)
	}
}

func TestFormatAnalyzer(t *testing.T) {
	t.Parallel()
	analysistest.Run(t, testData(t), flagAnalyzer(t, map[string]string{"types": fmtTypes}), "fmtcall")
}

func TestNewFormatAnalyzer(t *testing.T) {
	t.Parallel()
	runNew(t, analyzer.Config{Types: strings.Split(fmtTypes, ",")}, "fmtcall")
}
