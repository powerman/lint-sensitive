package plugin_test

import (
	"flag"
	"reflect"
	"slices"
	"testing"

	"github.com/golangci/plugin-module-register/register"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/powerman/lint-sensitive/analyzer"
	"github.com/powerman/lint-sensitive/plugin"
)

func newPlugin(t *testing.T, settings any) register.LinterPlugin {
	t.Helper()

	newFn, err := register.GetPlugin("sensitive")
	if err != nil {
		t.Fatal(err)
	}
	p, err := newFn(settings)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPlugin(t *testing.T) {
	t.Parallel()

	p := newPlugin(t, map[string]any{
		"types":            []any{"fakeplugin.Secret"},
		"detect-fields":    true,
		"require-gostring": true,
	})
	if got, want := p.GetLoadMode(), register.LoadModeTypesInfo; got != want {
		t.Errorf("GetLoadMode() = %q, want %q", got, want)
	}
	a := buildAnalyzer(t, p)

	// The settings reach the analyzer: the diagnostics in plugintest need all of them.
	analysistest.Run(t, analysistest.TestData(), a, "plugintest")
}

// buildAnalyzer returns the only analyzer of p.
func buildAnalyzer(t *testing.T, p register.LinterPlugin) *analysis.Analyzer {
	t.Helper()

	analyzers, err := p.BuildAnalyzers()
	if err != nil {
		t.Fatal(err)
	}
	if len(analyzers) != 1 {
		t.Fatalf("BuildAnalyzers() returned %d analyzers, want 1", len(analyzers))
	}
	return analyzers[0]
}

// TestSettingsMatchFlags verifies that the settings have the keys of the flags of the binary,
// except for the flags listed as not exposed.
func TestSettingsMatchFlags(t *testing.T) {
	t.Parallel()

	want := []string{"skip-tests", "skip-generated", "debug-types"}
	for field := range reflect.TypeFor[plugin.Settings]().Fields() {
		want = append(want, field.Tag.Get("json"))
	}
	var got []string
	analyzer.NewFromFlags().Flags.VisitAll(func(f *flag.Flag) { got = append(got, f.Name) })

	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("flags = %v, want settings and not exposed flags %v", got, want)
	}
}

func TestPluginInvalidPublic(t *testing.T) {
	t.Parallel()

	newFn, err := register.GetPlugin("sensitive")
	if err != nil {
		t.Fatal(err)
	}
	_, err = newFn(map[string]any{"public": []any{"example.com/a.T"}})
	if err == nil {
		t.Error("New() with a public entry without a field name succeeded, want error")
	}
}

func TestPluginUnknownSetting(t *testing.T) {
	t.Parallel()

	newFn, err := register.GetPlugin("sensitive")
	if err != nil {
		t.Fatal(err)
	}
	_, err = newFn(map[string]any{"skip-tests": true})
	if err == nil {
		t.Error("New() with an unknown setting succeeded, want error")
	}
}
