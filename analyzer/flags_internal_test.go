package analyzer

import (
	"flag"
	"go/token"
	"go/types"
	"reflect"
	"strings"
	"testing"

	"github.com/powerman/lint-sensitive/internal/vibecode"
)

// isSensitive reports whether m treats the exported string type name of package pkg as sensitive.
func isSensitive(m vibecode.Matcher, pkg, name string) bool {
	obj := types.NewTypeName(token.NoPos, types.NewPackage(pkg, "p"), name, nil)
	return m.IsSensitiveNamed(types.NewNamed(obj, types.Typ[types.String], nil))
}

// TestFlagsReachConfig verifies that every registered flag is bound to its own Config field.
// It fails when a flag is registered under one name but wired to another field,
// which the tests based on Config cannot detect.
func TestFlagsReachConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		flag, value string
		check       func(cfg Config, typesFlag, publicFlag string) bool
	}{
		{"types", "example.com/a.T", func(_ Config, typesFlag, _ string) bool { return typesFlag == "example.com/a.T" }},
		{"public", "example.com/a.T.F", func(_ Config, _, publicFlag string) bool { return publicFlag == "example.com/a.T.F" }},
		{"no-default-types", "true", func(c Config, _, _ string) bool { return c.NoDefaultTypes }},
		{"skip-tests", "true", func(c Config, _, _ string) bool { return c.SkipTests }},
		{"skip-generated", "true", func(c Config, _, _ string) bool { return c.SkipGenerated }},
		{"debug", "true", func(c Config, _, _ string) bool { return c.Debug }},
		{"detect-fields", "true", func(c Config, _, _ string) bool { return c.DetectFields }},
		{"require-marshal-json", "true", func(c Config, _, _ string) bool { return c.RequireMarshalJSON }},
		{"require-marshal-text", "true", func(c Config, _, _ string) bool { return c.RequireMarshalText }},
		{"require-format", "true", func(c Config, _, _ string) bool { return c.RequireFormat }},
		{"require-gostring", "true", func(c Config, _, _ string) bool { return c.RequireGoString }},
		{"require-string", "true", func(c Config, _, _ string) bool { return c.RequireString }},
	}

	covered := make(map[string]bool)
	for _, tc := range tests {
		covered[tc.flag] = true
		t.Run(tc.flag, func(t *testing.T) {
			t.Parallel()

			var (
				cfg                   Config
				typesFlag, publicFlag string
				fs                    flag.FlagSet
			)
			registerFlags(&fs, &cfg, &typesFlag, &publicFlag)
			err := fs.Set(tc.flag, tc.value)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.check(cfg, typesFlag, publicFlag) {
				t.Errorf("setting -%s=%s did not reach Config", tc.flag, tc.value)
			}
		})
	}

	var fs flag.FlagSet
	registerFlags(&fs, &Config{}, new(string), new(string))
	fs.VisitAll(func(f *flag.Flag) {
		if !covered[f.Name] {
			t.Errorf("flag %q is not covered by TestFlagsReachConfig", f.Name)
		}
	})
}

// TestFlagAnalyzersConfig verifies that the "sensitive" analyzer of NewFlagAnalyzers
// builds the configuration of the others from the flags.
func TestFlagAnalyzersConfig(t *testing.T) {
	t.Parallel()

	as, c := newFlagAnalyzers()
	fa := as[0]
	for name, value := range map[string]string{
		"types":            "example.com/a.T, example.com/b",
		"no-default-types": "true",
		"skip-tests":       "true",
		"detect-fields":    "true",
	} {
		err := fa.Flags.Set(name, value)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := fa.Run(nil)
	if err != nil {
		t.Fatal(err)
	}
	m := c.fields.Matcher
	if !isSensitive(m, "example.com/a", "T") || isSensitive(m, "example.com/a", "U") ||
		!isSensitive(m, "example.com/b", "U") || isSensitive(m, "github.com/powerman/sensitive", "Secret") {
		t.Error("-types and -no-default-types did not reach the matcher")
	}
	if !c.prints.Skip.Tests || !c.format.Skip.Tests || !c.fields.Skip.Tests || !c.fields.DetectFields {
		t.Errorf("other flags did not reach the analyzers: %+v", c)
	}
}

// TestFlagsInvalidPublic verifies that a malformed -sensitive.public entry is an error.
func TestFlagsInvalidPublic(t *testing.T) {
	t.Parallel()

	fa := NewFlagAnalyzers()[0]
	err := fa.Flags.Set("public", "example.com/a.T")
	if err != nil {
		t.Fatal(err)
	}
	_, err = fa.Run(nil)
	if err == nil || !strings.Contains(err.Error(), `invalid -sensitive.public entry "example.com/a.T"`) {
		t.Errorf("Run() error = %v, want invalid -sensitive.public entry", err)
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
