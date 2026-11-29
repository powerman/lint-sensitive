package sensitivefmt_test

import (
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivefmt"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivetest"
)

// run runs the analyzer on the testdata package pkg
// with the fake sensitive types of the sensitivefmt tests.
func run(t *testing.T, skip sensitive.Skip, pkg string) {
	t.Helper()

	cfg := sensitivefmt.Config{
		Matcher: sensitivetest.Matcher("fakesensitive.String", "fakeconceal.Text", "fakestringer"),
		Skip:    skip,
	}
	a := sensitivetest.Analyzer(func(pass *analysis.Pass) { sensitivefmt.Run(pass, cfg) })
	analysistest.Run(t, sensitivetest.TestData(t), a, pkg)
}

func TestAnalyzer(t *testing.T) {
	t.Parallel()
	run(t, sensitive.Skip{}, "fmtcall")
}

// TestSkip verifies that Skip.Tests and Skip.Generated apply to the analyzer.
func TestSkip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		skip sensitive.Skip
		pkg  string
	}{
		{"skip-tests", sensitive.Skip{Tests: true}, "skiptests_fmt"},
		{"skip-generated", sensitive.Skip{Generated: true}, "skipgen_fmt"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run(t, tc.skip, tc.pkg)
		})
	}
}
