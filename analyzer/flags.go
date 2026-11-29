package analyzer

import (
	"flag"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
)

// NewFlagAnalyzers returns the analyzers of the lint-sensitive binary:
// sensitive, sensitivefields, sensitiveprint and sensitivefmt.
// The first one registers the -sensitive.* flags,
// and when it runs it fills the configuration of the others from them
// (the flags are not parsed yet when the analyzers are created,
// but are before any analyzer runs);
// the others require it, so they fail if the configuration is invalid.
// The configuration is built once, when the first analyzer runs,
// so changing the flags afterwards, e.g. with [flag.FlagSet.Set],
// does not affect a set which has already run:
// create a new set instead.
// The -sensitive.detect-fields, -sensitive.require-* and -sensitive.debug flags
// affect only sensitivefields.
// Each call returns an independent set.
func NewFlagAnalyzers() []*analysis.Analyzer {
	as, _ := newFlagAnalyzers()
	return as
}

// newFlagAnalyzers is [NewFlagAnalyzers] which also returns the configuration of the analyzers.
func newFlagAnalyzers() ([]*analysis.Analyzer, *configs) {
	var (
		cfg           Config
		types, public string
		c             configs
		once          sync.Once
		err           error
	)
	fa := &analysis.Analyzer{
		Name: "sensitive",
		Doc:  "shared configuration for sensitive-value analyzers",
	}
	registerFlags(&fa.Flags, &cfg, &types, &public)
	fa.Run = func(*analysis.Pass) (any, error) {
		// The configuration is the same for every package, so it is built once.
		once.Do(func() {
			cfg.Types = splitCSV(types)
			cfg.PublicFields = splitCSV(public)
			c, err = newConfigs(cfg)
		})
		return nil, err
	}
	requires := []*analysis.Analyzer{inspect.Analyzer, fa}
	return append([]*analysis.Analyzer{fa}, newAnalyzers(requires, &c)...), &c
}

// registerFlags binds the flags to the fields of cfg,
// so a typo in a flag name cannot silently disconnect a flag from its Config field.
// Types and PublicFields are the exception:
// they are comma-separated strings which the caller splits.
func registerFlags(fs *flag.FlagSet, cfg *Config, types, public *string) {
	fs.StringVar(types, "types", "",
		"Comma-separated list of sensitive type package import paths "+
			"(optionally with .TypeName suffix to restrict to a specific type)")
	fs.StringVar(public, "public", "",
		"Comma-separated list of fields of sensitive types which never hold the secret "+
			"(import/path.TypeName.FieldName)")
	fs.BoolVar(&cfg.NoDefaultTypes, "no-default-types", false,
		"Do not seed the built-in default sensitive type list")
	fs.BoolVar(&cfg.SkipTests, "skip-tests", false,
		"Do not report diagnostics in _test.go files")
	fs.BoolVar(&cfg.SkipGenerated, "skip-generated", false,
		"Do not report diagnostics in generated files (Code generated ... DO NOT EDIT)")
	fs.BoolVar(&cfg.DetectFields, "detect-fields", false,
		"Report struct fields through which fmt could print a safe type's secret "+
			"even if no such print exists (sensitivefields only)")
	fs.BoolVar(&cfg.RequireMarshalJSON, "require-marshal-json", false,
		"Require all configured safe types to implement encoding.TextMarshaler or json.Marshaler, "+
			"or be opaque structs")
	fs.BoolVar(&cfg.RequireMarshalText, "require-marshal-text", false,
		"Require all configured safe types to implement encoding.TextMarshaler, "+
			"or be opaque String-level safe structs")
	fs.BoolVar(&cfg.RequireFormat, "require-format", false,
		"Require all configured safe types to implement fmt.Formatter or be structurally protected")
	fs.BoolVar(&cfg.RequireGoString, "require-gostring", false,
		"Require all configured safe types to implement fmt.GoStringer, fmt.Formatter, or be structurally protected")
	fs.BoolVar(&cfg.RequireString, "require-string", false,
		"Require all configured safe types to implement fmt.Stringer, fmt.Formatter, or be structurally protected")
	fs.BoolVar(&cfg.Debug, "debug", false,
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
