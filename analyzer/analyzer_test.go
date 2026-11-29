package analyzer_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/powerman/lint-sensitive/analyzer"
)

// reliabilityTypes is testTypes without fakeplayground, which no reliability testdata uses.
var reliabilityTypes = []string{"fakesensitive", "fakesecrecy.Secret", "fakelogfusc", "fakeconceal.Text", "fakeconceal.Bytes", "fakecamo"}

// testData returns the directory of the test packages, which is shared with the analyzers.
func testData(t *testing.T) string {
	t.Helper()

	dir, err := filepath.Abs(filepath.Join("..", "internal", "vibecode", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

const testTypes = "fakesensitive,fakeplayground,fakelogfusc,fakesecrecy.Secret,fakeconceal.Text,fakeconceal.Bytes,fakecamo"

// fmtTypes are the safe types of the sensitivefmt tests.
const fmtTypes = "fakesensitive.String,fakeconceal.Text,fakestringer"

// flagAnalyzer returns the analyzer with the given name from a fresh analyzer.NewFlagAnalyzers()
// whose -sensitive.types flag is set to testTypes and -sensitive.detect-fields is enabled.
func flagAnalyzer(t *testing.T, name string) *analysis.Analyzer {
	t.Helper()

	return flagAnalyzerTypes(t, name, testTypes)
}

// flagAnalyzerTypes is like flagAnalyzer with the given -sensitive.types.
func flagAnalyzerTypes(t *testing.T, name, types string) *analysis.Analyzer {
	t.Helper()

	analyzers := analyzer.NewFlagAnalyzers()
	for flag, value := range map[string]string{"types": types, "detect-fields": "true"} {
		err := analyzers[0].Flags.Set(flag, value)
		if err != nil {
			t.Fatalf("set -%s flag: %v", flag, err)
		}
	}
	i := slices.IndexFunc(analyzers, func(a *analysis.Analyzer) bool { return a.Name == name })
	if i < 0 {
		t.Fatalf("%s not found in NewFlagAnalyzers() result", name)
	}
	return analyzers[i]
}

func TestFieldsAnalyzer(t *testing.T) {
	t.Parallel()
	analysistest.Run(t, testData(t), flagAnalyzer(t, "sensitivefields"), "fields")
}

func TestPrintAnalyzer(t *testing.T) {
	t.Parallel()
	analysistest.Run(t, testData(t), flagAnalyzer(t, "sensitiveprint"), "printcheck")
}

// runNew runs the analyzer with the given name from analyzer.New(cfg) on the testdata package pkg.
func runNew(t *testing.T, cfg analyzer.Config, name, pkg string) {
	t.Helper()

	analyzers, err := analyzer.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(analyzers, func(a *analysis.Analyzer) bool { return a.Name == name })
	if i < 0 {
		t.Fatalf("%s not found in New() result", name)
	}
	analysistest.Run(t, testData(t), analyzers[i], pkg)
}

func TestNewFieldsAnalyzer(t *testing.T) {
	t.Parallel()
	runNew(t, analyzer.Config{Types: strings.Split(testTypes, ","), DetectFields: true}, "sensitivefields", "fields")
}

func TestNewPrintAnalyzer(t *testing.T) {
	t.Parallel()
	runNew(t, analyzer.Config{Types: strings.Split(testTypes, ",")}, "sensitiveprint", "printcheck")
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
		runNew(t, cfg, "sensitivefields", "public_off")
	})
	t.Run("declared", func(t *testing.T) {
		t.Parallel()
		cfg := cfg
		cfg.PublicFields = []string{"fakesensitive.Credential.ID"}
		runNew(t, cfg, "sensitivefields", "public_on")
	})
}

// TestInvalidPublicFields verifies that a malformed entry is an error of New.
func TestInvalidPublicFields(t *testing.T) {
	t.Parallel()

	_, err := analyzer.New(analyzer.Config{PublicFields: []string{"fakesensitive.Credential"}})
	if err == nil || !strings.Contains(err.Error(), `invalid -sensitive.public entry "fakesensitive.Credential"`) {
		t.Errorf("New() error = %v, want invalid -sensitive.public entry", err)
	}
}

func TestFormatAnalyzer(t *testing.T) {
	t.Parallel()
	analysistest.Run(t, testData(t), flagAnalyzerTypes(t, "sensitivefmt", fmtTypes), "fmtcall")
}

func TestNewFormatAnalyzer(t *testing.T) {
	t.Parallel()
	runNew(t, analyzer.Config{Types: strings.Split(fmtTypes, ",")}, "sensitivefmt", "fmtcall")
}
