package analyzer

import (
	"flag"
	"strings"
)

// registerFlags binds the flags to the fields of cfg.
// A repeated list flag replaces the list instead of appending to it.
func registerFlags(fs *flag.FlagSet, cfg *Config) {
	fs.Func("types",
		"Comma-separated list of sensitive type package import paths "+
			"(optionally with .TypeName suffix to restrict to a specific type)",
		func(s string) error {
			cfg.Types = splitCSV(s)
			return nil
		})
	fs.Func("public",
		"Comma-separated list of fields of sensitive types which never hold the secret "+
			"(import/path.TypeName.FieldName)",
		func(s string) error {
			list := splitCSV(s)
			err := validatePublicFields(list)
			if err != nil {
				return err
			}
			cfg.PublicFields = list
			return nil
		})
	fs.BoolVar(&cfg.NoDefaultTypes, "no-default-types", false,
		"Do not seed the built-in default sensitive type list")
	fs.BoolVar(&cfg.SkipTests, "skip-tests", false,
		"Do not report diagnostics in _test.go files")
	fs.BoolVar(&cfg.SkipGenerated, "skip-generated", false,
		"Do not report diagnostics in generated files (Code generated ... DO NOT EDIT)")
	fs.BoolVar(&cfg.DetectFields, "detect-fields", false,
		"Report struct fields through which fmt could print a sensitive type's secret "+
			"even if no such print exists")
	fs.BoolVar(&cfg.RequireMarshalJSON, "require-marshal-json", false,
		"Require all configured sensitive types to implement encoding.TextMarshaler or json.Marshaler, "+
			"or be opaque structs")
	fs.BoolVar(&cfg.RequireMarshalText, "require-marshal-text", false,
		"Require all configured sensitive types to implement encoding.TextMarshaler, "+
			"or be opaque String-level safe structs")
	fs.BoolVar(&cfg.RequireFormat, "require-format", false,
		"Require all configured sensitive types to implement fmt.Formatter or be structurally protected")
	fs.BoolVar(&cfg.RequireGoString, "require-gostring", false,
		"Require all configured sensitive types to implement fmt.GoStringer, fmt.Formatter, or be structurally protected")
	fs.BoolVar(&cfg.RequireString, "require-string", false,
		"Require all configured sensitive types to implement fmt.Stringer, fmt.Formatter, or be structurally protected")
	// Not -debug: singlechecker has its own -debug flag.
	fs.BoolVar(&cfg.DebugTypes, "debug-types", false,
		"Print sensitive type classification to stderr")
}

// splitCSV splits a comma-separated string, trims whitespace from each element,
// and drops empty entries.
func splitCSV(s string) []string {
	var result []string
	for entry := range strings.SplitSeq(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry != "" {
			result = append(result, entry)
		}
	}
	return result
}
