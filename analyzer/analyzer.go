// Package analyzer provides analyzers for detecting sensitive value leaks
// through Go's fmt reflection and builtin print/println,
// and for optionally checking that safe types implement the interfaces needed to stay redacted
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

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"

	"github.com/powerman/lint-sensitive/internal/vibecode"
	"github.com/powerman/lint-sensitive/internal/vibecode/levelcheck"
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
	"github.com/shoenig/go-conceal.Text": {vibecode.MethodMarshalText},
}

// publicFields lists fields of known types which fmt prints but which never hold the secret,
// so they do not break the structural protection of the type.
// They apply to a matched type whether it comes from defaultTypes or not.
// Only top-level fields of the listed type are skipped, not fields of nested types.
var publicFields = map[string][]string{ // Const.
	// A maphash fingerprint with a per-process seed, used for ==.
	"github.com/rbranson/camo.Secret": {"hash"},
}

// Config controls which packages' named types are considered sensitive.
type Config struct {
	// Types lists sensitive types.
	// Each entry is either an import path (every named type in the package is sensitive)
	// or "import/path.TypeName" (only that named type).
	Types []string

	// NoDefaultTypes, when true, omits the built-in default types list
	// so that only Types are considered sensitive.
	NoDefaultTypes bool

	// PublicFields lists fields of configured types which never hold the secret,
	// as "import/path.TypeName.FieldName".
	// They are ignored when deciding whether the type is structurally protected
	// or an opaque struct, like the built-in entries for known types.
	// A malformed entry makes [New] return an error.
	// Analyzers of [NewFlagAnalyzers] report it instead, as a failure of the sensitive analyzer.
	PublicFields []string

	// SkipTests, when true, suppresses diagnostics in _test.go files.
	SkipTests bool

	// SkipGenerated, when true, suppresses diagnostics in generated files
	// (those containing the standard "// Code generated ... DO NOT EDIT." header).
	SkipGenerated bool

	// DetectFields, when true, makes the fields analyzer report struct fields
	// where an unexported field or a non-Formatter pointer on the path
	// would let fmt print a safe type's secret with some verb,
	// even if no such print exists.
	// It does not affect the Require* levels.
	DetectFields bool

	// RequireMarshalJSON, when true, emits diagnostics for safe types
	// that neither implement encoding.TextMarshaler or json.Marshaler
	// nor are opaque structs (all fields unexported, none embedded).
	RequireMarshalJSON bool

	// RequireMarshalText, when true, emits diagnostics for safe types
	// that neither implement encoding.TextMarshaler
	// nor are opaque structs which are String-level safe.
	RequireMarshalText bool

	// RequireFormat, when true, emits diagnostics for safe types
	// that do not implement fmt.Formatter
	// and are not structurally protected
	// (**T, *interface{}, chan T, func() T, unsafe.Pointer, *<non-compound>).
	RequireFormat bool

	// RequireGoString, when true, emits diagnostics for safe types
	// that do not implement fmt.GoStringer, fmt.Formatter,
	// and are not structurally protected.
	RequireGoString bool

	// RequireString, when true, emits diagnostics for safe types
	// that do not implement fmt.Stringer, fmt.Formatter,
	// and are not structurally protected.
	RequireString bool

	// When Debug is true, the analyzer prints diagnostic output to stderr
	// showing the classification of each sensitive type.
	Debug bool
}

// New returns analyzers configured by cfg.
// The error reports an invalid cfg.
func New(cfg Config) ([]*analysis.Analyzer, error) {
	c, err := newConfigs(cfg)
	if err != nil {
		return nil, err
	}
	return newAnalyzers([]*analysis.Analyzer{inspect.Analyzer}, &c), nil
}

// configs are the parts of Config which the analyzers need, in their own formats.
type configs struct {
	fields sensitivefields.Config
	prints sensitiveprint.Config
	format sensitivefmt.Config
}

// newAnalyzers creates the analyzers which read their configuration from c when they run.
func newAnalyzers(requires []*analysis.Analyzer, c *configs) []*analysis.Analyzer {
	return []*analysis.Analyzer{
		sensitivefields.New(requires, &c.fields),
		sensitiveprint.New(requires, &c.prints),
		sensitivefmt.New(requires, &c.format),
	}
}

// newConfigs splits cfg between the analyzers.
func newConfigs(cfg Config) (configs, error) {
	vcfg, err := newVibecodeConfig(cfg)
	if err != nil {
		return configs{}, err
	}
	m := vibecode.NewMatcher(vcfg)
	skip := vibecode.Skip{Tests: cfg.SkipTests, Generated: cfg.SkipGenerated}
	return configs{
		fields: sensitivefields.Config{
			Matcher:      m,
			Skip:         skip,
			DetectFields: cfg.DetectFields,
			Levels: levelcheck.Config{
				MarshalJSON: cfg.RequireMarshalJSON,
				MarshalText: cfg.RequireMarshalText,
				Format:      cfg.RequireFormat,
				GoString:    cfg.RequireGoString,
				String:      cfg.RequireString,
			},
		},
		prints: sensitiveprint.Config{Matcher: m, Skip: skip},
		format: sensitivefmt.Config{Matcher: m, Skip: skip},
	}, nil
}

// newVibecodeConfig returns the part of cfg which describes the sensitive types,
// merged with the built-in data about known libraries.
// The error reports a malformed entry of cfg.PublicFields.
func newVibecodeConfig(cfg Config) (vibecode.Config, error) {
	vcfg := vibecode.Config{
		Public:    make(map[string][]string, len(publicFields)+len(cfg.PublicFields)),
		Revealing: maps.Clone(revealingMethods),
		Debug:     cfg.Debug,
	}
	add := func(entry string) {
		if pkg, name, ok := vibecode.ParseTypeEntry(entry); ok {
			vcfg.Types = append(vcfg.Types, vibecode.PackageType{Pkg: pkg, Name: name})
		} else {
			vcfg.Packages = append(vcfg.Packages, entry)
		}
	}
	if !cfg.NoDefaultTypes {
		for _, e := range defaultTypes {
			add(e)
		}
	}
	for _, e := range cfg.Types {
		add(e)
	}
	for k, names := range publicFields {
		vcfg.Public[k] = slices.Clone(names)
	}
	for _, e := range cfg.PublicFields {
		key, field, err := parsePublicField(e)
		if err != nil {
			return vibecode.Config{}, fmt.Errorf("invalid -sensitive.public entry %q: %w", e, err)
		}
		vcfg.Public[key] = append(vcfg.Public[key], field)
	}
	return vcfg, nil
}

var errBadPublicField = errors.New("want import/path.TypeName.FieldName with an exported TypeName")

// parsePublicField splits "import/path.TypeName.FieldName"
// into the key of the type (as returned by [vibecode.QualifiedName]) and the field name.
func parsePublicField(entry string) (typeKey, field string, err error) {
	typeKey, field, ok := vibecode.CutLast(entry)
	if !ok || !token.IsIdentifier(field) {
		return "", "", errBadPublicField
	}
	if _, _, valid := vibecode.ParseTypeEntry(typeKey); !valid {
		return "", "", errBadPublicField
	}
	return typeKey, field, nil
}
