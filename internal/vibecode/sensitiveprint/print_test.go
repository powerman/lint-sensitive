package sensitiveprint_test

import (
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/go/analysis/passes/inspect"

	"github.com/powerman/lint-sensitive/internal/vibecode/sensitiveprint"
	"github.com/powerman/lint-sensitive/internal/vibecode/vibetest"
)

func TestAnalyzer(t *testing.T) {
	t.Parallel()

	cfg := sensitiveprint.Config{Matcher: vibetest.Matcher(
		"fakesensitive", "fakeplayground", "fakelogfusc", "fakesecrecy.Secret",
		"fakeconceal.Text", "fakeconceal.Bytes", "fakecamo",
	)}
	a := sensitiveprint.New([]*analysis.Analyzer{inspect.Analyzer}, &cfg)
	analysistest.Run(t, vibetest.TestData(t), a, "printcheck")
}
