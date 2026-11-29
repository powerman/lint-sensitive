package plugin

import (
	"reflect"
	"testing"

	"github.com/golangci/plugin-module-register/register"

	"github.com/powerman/lint-sensitive/analyzer"
)

// TestSettingsConfig verifies that every setting reaches its own Config field.
// It fails when config swaps two fields or forgets a new setting.
func TestSettingsConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		key   string
		value any
		want  analyzer.Config
	}{
		{"types", []any{"example.com/a.T"}, analyzer.Config{Types: []string{"example.com/a.T"}}},
		{"public", []any{"example.com/a.T.F"}, analyzer.Config{PublicFields: []string{"example.com/a.T.F"}}},
		{"no-default-types", true, analyzer.Config{NoDefaultTypes: true}},
		{"detect-fields", true, analyzer.Config{DetectFields: true}},
		{"require-marshal-json", true, analyzer.Config{RequireMarshalJSON: true}},
		{"require-marshal-text", true, analyzer.Config{RequireMarshalText: true}},
		{"require-format", true, analyzer.Config{RequireFormat: true}},
		{"require-gostring", true, analyzer.Config{RequireGoString: true}},
		{"require-string", true, analyzer.Config{RequireString: true}},
	}

	covered := make(map[string]bool)
	for _, tc := range tests {
		covered[tc.key] = true
		t.Run(tc.key, func(t *testing.T) {
			t.Parallel()

			s, err := register.DecodeSettings[Settings](map[string]any{tc.key: tc.value})
			if err != nil {
				t.Fatal(err)
			}
			got := s.config()
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("config() = %+v, want %+v", got, tc.want)
			}
		})
	}

	for field := range reflect.TypeFor[Settings]().Fields() {
		key := field.Tag.Get("json")
		if !covered[key] {
			t.Errorf("setting %q is not covered by TestSettingsConfig", key)
		}
	}
}
