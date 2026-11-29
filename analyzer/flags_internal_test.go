package analyzer

import (
	"flag"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestFlagsReachConfig verifies that every registered flag is bound to its own Config field.
// It fails when a flag is registered under one name but wired to another field,
// which the tests based on Config cannot detect.
func TestFlagsReachConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		flag, value string
		check       func(cfg Config) bool
	}{
		{"types", "example.com/a.T, example.com/b", func(c Config) bool {
			return slices.Equal(c.Types, []string{"example.com/a.T", "example.com/b"})
		}},
		{"public", "example.com/a.T.F", func(c Config) bool {
			return slices.Equal(c.PublicFields, []string{"example.com/a.T.F"})
		}},
		{"no-default-types", "true", func(c Config) bool { return c.NoDefaultTypes }},
		{"skip-tests", "true", func(c Config) bool { return c.SkipTests }},
		{"skip-generated", "true", func(c Config) bool { return c.SkipGenerated }},
		{"debug-types", "true", func(c Config) bool { return c.DebugTypes }},
		{"detect-fields", "true", func(c Config) bool { return c.DetectFields }},
		{"require-marshal-json", "true", func(c Config) bool { return c.RequireMarshalJSON }},
		{"require-marshal-text", "true", func(c Config) bool { return c.RequireMarshalText }},
		{"require-format", "true", func(c Config) bool { return c.RequireFormat }},
		{"require-gostring", "true", func(c Config) bool { return c.RequireGoString }},
		{"require-string", "true", func(c Config) bool { return c.RequireString }},
	}

	covered := make(map[string]bool)
	for _, tc := range tests {
		covered[tc.flag] = true
		t.Run(tc.flag, func(t *testing.T) {
			t.Parallel()

			var (
				cfg Config
				fs  flag.FlagSet
			)
			registerFlags(&fs, &cfg)
			err := fs.Set(tc.flag, tc.value)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.check(cfg) {
				t.Errorf("setting -%s=%s did not reach Config", tc.flag, tc.value)
			}
		})
	}

	var fs flag.FlagSet
	registerFlags(&fs, &Config{})
	fs.VisitAll(func(f *flag.Flag) {
		if !covered[f.Name] {
			t.Errorf("flag %q is not covered by TestFlagsReachConfig", f.Name)
		}
	})
}

// TestFlagsInvalidPublic verifies that a malformed -public entry is an error of the flag
// and does not change the configuration.
func TestFlagsInvalidPublic(t *testing.T) {
	t.Parallel()

	cfg := Config{PublicFields: []string{"example.com/a.T.F"}}
	var fs flag.FlagSet
	registerFlags(&fs, &cfg)
	err := fs.Set("public", "example.com/b.T.F,example.com/a.T")
	if err == nil || !strings.Contains(err.Error(), `invalid public field "example.com/a.T"`) {
		t.Errorf("Set() error = %v, want invalid public field", err)
	}
	if !slices.Equal(cfg.PublicFields, []string{"example.com/a.T.F"}) {
		t.Errorf("PublicFields = %v, want unchanged", cfg.PublicFields)
	}
}

func TestSplitCSV(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  []string
	}{
		{input: "", want: nil},
		{input: "pkg.A,pkg.B", want: []string{"pkg.A", "pkg.B"}},
		{input: "  pkg.A,  pkg.B  ", want: []string{"pkg.A", "pkg.B"}},
		{input: ",pkg.A,,pkg.B,", want: []string{"pkg.A", "pkg.B"}},
		{input: "single", want: []string{"single"}},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			t.Parallel()
			got := splitCSV(tt.input)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("splitCSV(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}
