package sensitiveprint_test

import (
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/powerman/lint-sensitive/internal/vibecode/sensitiveprint"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivetest"
)

func TestAnalyzer(t *testing.T) {
	t.Parallel()

	cfg := sensitiveprint.Config{Matcher: sensitivetest.Matcher(
		"fakesensitive", "fakeplayground", "fakelogfusc", "fakesecrecy.Secret",
		"fakeconceal.Text", "fakeconceal.Bytes", "fakecamo",
	)}
	a := sensitivetest.Analyzer(func(pass *analysis.Pass) { sensitiveprint.Run(pass, cfg) })
	analysistest.Run(t, sensitivetest.TestData(t), a, "printcheck")
}
