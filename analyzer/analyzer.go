// Package analyzer provides the sensitive analyzer,
// which detects sensitive value leaks through Go's fmt reflection and builtin print/println,
// and optionally checks that sensitive types implement the interfaces needed to stay redacted
// in JSON, text marshaling and fmt output.
//
// By default, sensitive types are those defined in github.com/powerman/sensitive,
// github.com/go-playground/sensitive, github.com/negrel/secrecy.Secret,
// github.com/angusgmorrison/logfusc.Secret,
// github.com/rsjethani/secret/v2.Text and /v3.Text,
// github.com/shoenig/go-conceal.Text and .Bytes,
// and github.com/rbranson/camo.Secret.
package analyzer

import (
	"errors"
	"fmt"
	"go/token"
	"maps"
	"slices"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/analysis/passes/printf"

	"github.com/powerman/lint-sensitive/internal/vibecode/levelcheck"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivefields"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivefmt"
	"github.com/powerman/lint-sensitive/internal/vibecode/sensitiveprint"
)

// defaultTypes is the default set of sensitive package import paths.
var defaultTypes = []string{ // Const.
	"github.com/powerman/sensitive",
	"github.com/go-playground/sensitive",
	"github.com/negrel/secrecy.Secret",
	"github.com/angusgmorrison/logfusc.Secret",
	"github.com/rsjethani/secret/v2.Text",
	"github.com/rsjethani/secret/v3.Text",
	"github.com/shoenig/go-conceal.Text",
	"github.com/shoenig/go-conceal.Bytes",
	"github.com/rbranson/camo.Secret",
}

// revealingMethods lists methods of known types which match a fmt/encoding interface
// by signature but output the secret, so they fail every surface they serve.
// They apply to a matched type whether it comes from defaultTypes or not.
var revealingMethods = map[string][]string{ // Const.
	"github.com/shoenig/go-conceal.Text": {sensitive.MethodMarshalText},
}

// publicFields lists fields of known types which fmt prints but which never hold the secret,
// so they do not break the structural protection of the type.
// They apply to a matched type whether it comes from defaultTypes or not.
// Only top-level fields of the listed type are skipped, not fields of nested types.
var publicFields = map[string][]string{ // Const.
	// A maphash fingerprint with a per-process seed, used for ==.
	"github.com/rbranson/camo.Secret": {"hash"},
}

// Config configures the analyzer.
type Config struct {
	// Types lists sensitive types.
	// Each entry is either an import path
	// (every exported named type in the package which is not an interface is sensitive)
	// or "import/path.TypeName" (only that named type).
	Types []string

	// NoDefaultTypes, when true, omits the built-in default types list
	// so that only Types are considered sensitive.
	NoDefaultTypes bool

	// PublicFields lists fields of configured types which never hold the secret,
	// as "import/path.TypeName.FieldName".
	// They are ignored when deciding whether the type is structurally protected
	// or an opaque struct, like the built-in entries for known types.
	// A malformed entry is an error of [Config.Resolve].
	PublicFields []string

	// SkipTests, when true, suppresses diagnostics in _test.go files.
	SkipTests bool

	// SkipGenerated, when true, suppresses diagnostics in generated files
	// (those containing the standard "// Code generated ... DO NOT EDIT." header).
	SkipGenerated bool

	// DetectFields, when true, reports struct fields
	// where an unexported field or a non-Formatter pointer on the path
	// would let fmt print a sensitive type's secret with some verb,
	// even if no such print exists.
	// It does not affect the Require* levels.
	DetectFields bool

	// RequireMarshalJSON, when true, emits diagnostics for sensitive types
	// that neither implement encoding.TextMarshaler or json.Marshaler
	// nor are opaque structs (all fields unexported, none embedded).
	RequireMarshalJSON bool

	// RequireMarshalText, when true, emits diagnostics for sensitive types
	// that neither implement encoding.TextMarshaler
	// nor are opaque structs which are String-level safe.
	RequireMarshalText bool

	// RequireFormat, when true, emits diagnostics for sensitive types
	// that do not implement fmt.Formatter
	// and are not structurally protected
	// (**T, *interface{}, chan T, func() T, unsafe.Pointer, *<non-compound>).
	RequireFormat bool

	// RequireGoString, when true, emits diagnostics for sensitive types
	// that do not implement fmt.GoStringer, fmt.Formatter,
	// and are not structurally protected.
	RequireGoString bool

	// RequireString, when true, emits diagnostics for sensitive types
	// that do not implement fmt.Stringer, fmt.Formatter,
	// and are not structurally protected.
	RequireString bool

	// When DebugTypes is true, the analyzer prints diagnostic output to stderr
	// showing the classification of each sensitive type.
	DebugTypes bool
}

// Clone returns a deep copy of c.
func (c Config) Clone() Config {
	c.Types = slices.Clone(c.Types)
	c.PublicFields = slices.Clone(c.PublicFields)
	return c
}

// Resolve returns a validated deep copy of c.
// It is idempotent.
func (c Config) Resolve() (Config, error) {
	c = c.Clone()
	return c, validatePublicFields(c.PublicFields)
}

// New returns the analyzer configured by cfg.
// The error reports an invalid cfg.
// The analyzer has no flags: a driver which sets them needs [NewFromFlags].
func New(cfg Config) (*analysis.Analyzer, error) {
	cfg, err := cfg.Resolve()
	if err != nil {
		return nil, err
	}
	c := cfg.checks()
	return newAnalyzer(func(pass *analysis.Pass) error {
		c.run(pass)
		return nil
	}), nil
}

// NewFromFlags returns the analyzer configured by its flags,
// for a driver which sets them: singlechecker, multichecker or go vet.
// The configuration is resolved when the analyzer first runs,
// and later changes of the flags do not affect it.
// A flag rejects a malformed value,
// and any other error of [Config.Resolve] is returned by every pass.
func NewFromFlags() *analysis.Analyzer {
	var cfg Config
	build := sync.OnceValues(func() (checks, error) {
		resolved, err := cfg.Resolve()
		if err != nil {
			return checks{}, err
		}
		return resolved.checks(), nil
	})
	a := newAnalyzer(func(pass *analysis.Pass) error {
		c, err := build()
		if err != nil {
			return err
		}
		c.run(pass)
		return nil
	})
	registerFlags(&a.Flags, &cfg)
	return a
}

// newAnalyzer returns the analyzer which calls run for every pass.
func newAnalyzer(run func(*analysis.Pass) error) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "sensitive",
		Doc: "detect sensitive values printed by fmt or builtin print/println, " +
			"and optionally check the protection of sensitive types",
		Requires: []*analysis.Analyzer{inspect.Analyzer, printf.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			return nil, run(pass)
		},
	}
}

// checks are the checks of the analyzer, configured by one Config.
type checks struct {
	fields sensitivefields.Config
	prints sensitiveprint.Config
	format sensitivefmt.Config
}

// run runs the checks on one pass.
func (c checks) run(pass *analysis.Pass) {
	sensitivefields.Run(pass, c.fields)
	sensitiveprint.Run(pass, c.prints)
	sensitivefmt.Run(pass, c.format)
}

// checks splits c between the checks.
// It panics if c is not resolved.
func (c Config) checks() checks {
	m := sensitive.NewMatcher(c.sensitiveConfig())
	skip := sensitive.Skip{Tests: c.SkipTests, Generated: c.SkipGenerated}
	return checks{
		fields: sensitivefields.Config{
			Matcher:      m,
			Skip:         skip,
			DetectFields: c.DetectFields,
			Levels: levelcheck.Config{
				MarshalJSON: c.RequireMarshalJSON,
				MarshalText: c.RequireMarshalText,
				Format:      c.RequireFormat,
				GoString:    c.RequireGoString,
				String:      c.RequireString,
			},
		},
		prints: sensitiveprint.Config{Matcher: m, Skip: skip},
		format: sensitivefmt.Config{Matcher: m, Skip: skip},
	}
}

// sensitiveConfig returns the part of c which describes the sensitive types,
// merged with the built-in data about known libraries.
// It panics if c is not resolved.
func (c Config) sensitiveConfig() sensitive.Config {
	scfg := sensitive.Config{
		Public:     make(map[string][]string, len(publicFields)+len(c.PublicFields)),
		Revealing:  maps.Clone(revealingMethods),
		DebugTypes: c.DebugTypes,
	}
	if !c.NoDefaultTypes {
		scfg.AddSensitive(defaultTypes...)
	}
	scfg.AddSensitive(c.Types...)
	for k, names := range publicFields {
		scfg.Public[k] = slices.Clone(names)
	}
	for _, e := range c.PublicFields {
		key, field, err := parsePublicField(e)
		if err != nil {
			panic(fmt.Sprintf("analyzer: Config is not resolved: %v", err))
		}
		scfg.Public[key] = append(scfg.Public[key], field)
	}
	return scfg
}

var errBadPublicField = errors.New("want import/path.TypeName.FieldName with an exported TypeName")

// validatePublicFields returns the error of the first malformed entry.
func validatePublicFields(entries []string) error {
	for _, e := range entries {
		_, _, err := parsePublicField(e)
		if err != nil {
			return err
		}
	}
	return nil
}

// parsePublicField splits "import/path.TypeName.FieldName"
// into the key of the type (as returned by [sensitive.QualifiedName]) and the field name.
func parsePublicField(entry string) (typeKey, field string, err error) {
	typeKey, field, ok := sensitive.CutLast(entry)
	if !ok || !token.IsIdentifier(field) {
		return "", "", fmt.Errorf("invalid public field %q: %w", entry, errBadPublicField)
	}
	if _, _, valid := sensitive.ParseTypeEntry(typeKey); !valid {
		return "", "", fmt.Errorf("invalid public field %q: %w", entry, errBadPublicField)
	}
	return typeKey, field, nil
}
