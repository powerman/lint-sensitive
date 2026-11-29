package sensitivefmt_test

import (
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/go/analysis/passes/inspect"

	"github.com/powerman/lint-sensitive/internal/vibecode"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivefmt"
	"github.com/powerman/lint-sensitive/internal/vibecode/vibetest"
)

// run runs the analyzer on the testdata package pkg
// with the fake safe types of the sensitivefmt tests.
func run(t *testing.T, skip vibecode.Skip, pkg string) {
	t.Helper()

	cfg := sensitivefmt.Config{
		Matcher: vibetest.Matcher("fakesensitive.String", "fakeconceal.Text", "fakestringer"),
		Skip:    skip,
	}
	a := sensitivefmt.New([]*analysis.Analyzer{inspect.Analyzer}, &cfg)
	analysistest.Run(t, vibetest.TestData(t), a, pkg)
}

func TestAnalyzer(t *testing.T) {
	t.Parallel()
	run(t, vibecode.Skip{}, "fmtcall")
}

// TestSkip verifies that Skip.Tests and Skip.Generated apply to the analyzer.
func TestSkip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		skip vibecode.Skip
		pkg  string
	}{
		{"skip-tests", vibecode.Skip{Tests: true}, "skiptests_fmt"},
		{"skip-generated", vibecode.Skip{Generated: true}, "skipgen_fmt"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run(t, tc.skip, tc.pkg)
		})
	}
}
