// Package sensitive is the core shared by the checks:
// the matching of sensitive types,
// the classification of a sensitive type, and the walk of fmt over a type.
// The checks themselves are in the sibling packages.
// The package knows nothing about the configuration of the linter:
// it is given the already parsed data, see [Config].
package sensitive

import (
	"go/token"
	"go/types"
	"strings"
	"sync"

	"golang.org/x/tools/go/types/typeutil"
)

// PackageType is a named type, identified by the import path of its package and its name.
type PackageType struct {
	Pkg  string
	Name string
}

// CutLast splits s around the last dot.
// The standard library has no such function in Go 1.26, the version required by go.mod.
func CutLast(s string) (before, after string, found bool) {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// ParseTypeEntry splits "import/path.TypeName" with an exported TypeName.
// It reports false for any other entry,
// e.g. an import path which ends with a dot-suffix like "gopkg.in/yaml.v3".
func ParseTypeEntry(entry string) (pkg, name string, ok bool) {
	pkg, name, ok = CutLast(entry)
	if !ok || pkg == "" || !token.IsIdentifier(name) || !token.IsExported(name) {
		return "", "", false
	}
	return pkg, name, true
}

// Config describes which types are sensitive and what is known about them.
type Config struct {
	// Packages lists import paths: every exported named type
	// which is not an interface is sensitive in these packages.
	Packages []string

	// Types lists sensitive named types.
	Types []PackageType

	// Public maps a [QualifiedName] of a sensitive type to the names of its fields
	// which fmt prints but which never hold the secret,
	// so they do not break the structural protection of the type.
	// Only top-level fields of the type are skipped, not fields of nested types.
	Public map[string][]string

	// Revealing maps a [QualifiedName] of a sensitive type to the names of its methods
	// which match a fmt/encoding interface by signature but output the secret,
	// so they fail every surface they serve.
	Revealing map[string][]string

	// When DebugTypes is true,
	// a Checker prints the classification of each sensitive type to stderr.
	DebugTypes bool
}

// AddSensitive adds each entry to Packages or Types.
// An entry is an import path (every exported type of the package)
// or "import/path.TypeName" (only that type), see [ParseTypeEntry].
func (c *Config) AddSensitive(entries ...string) {
	for _, e := range entries {
		pkg, name, ok := ParseTypeEntry(e)
		if ok {
			c.Types = append(c.Types, PackageType{Pkg: pkg, Name: name})
		} else {
			c.Packages = append(c.Packages, e)
		}
	}
}

// Matcher matches the configured sensitive types.
// It is built from a [Config] by [NewMatcher] and read-only after that,
// except that a debug line is printed once for all copies of one Matcher.
type Matcher struct {
	packages  map[string]bool
	types     map[PackageType]bool
	public    map[string][]string
	revealing map[string][]string

	debug        bool
	debugPrinted *sync.Map
}

// Checker is the per-pass state of the checks which classify sensitive types.
// A Checker must not outlive its pass, see AGENTS.md ("Lifecycle and configuration").
type Checker struct {
	Matcher

	classes typeutil.Map // types.Type -> *TypeClass
	msets   typeutil.MethodSetCache
}

// NewChecker returns a Checker for one pass.
func NewChecker(m Matcher) *Checker { return &Checker{Matcher: m} }

// NewMatcher builds a Matcher from cfg.
func NewMatcher(cfg Config) Matcher {
	m := Matcher{
		packages:     make(map[string]bool, len(cfg.Packages)),
		types:        make(map[PackageType]bool, len(cfg.Types)),
		public:       cfg.Public,
		revealing:    cfg.Revealing,
		debug:        cfg.DebugTypes,
		debugPrinted: new(sync.Map),
	}
	for _, p := range cfg.Packages {
		m.packages[p] = true
	}
	for _, t := range cfg.Types {
		m.types[t] = true
	}
	return m
}

// IsSensitiveNamed reports whether t is a named type
// whose defining package is in the configured set.
// Uses the defining package (named.Obj().Pkg().Path()),
// which is robust against renamed imports and dot-imports.
//
// When a package-only entry is used (no explicit type name),
// interface and unexported types are not considered sensitive.
func (m Matcher) IsSensitiveNamed(t types.Type) bool {
	_, ok := m.SensitiveNamed(t)
	return ok
}

// SensitiveNamed is like [Matcher.IsSensitiveNamed]
// but also returns the unaliased named type.
func (m Matcher) SensitiveNamed(t types.Type) (*types.Named, bool) {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return nil, false
	}
	pkg := named.Obj().Pkg()
	if pkg == nil {
		return nil, false
	}
	if m.packages[pkg.Path()] {
		// A package-only entry matches all named types,
		// but interface and unexported types should not be treated as sensitive.
		_, isInterface := named.Underlying().(*types.Interface)
		return named, !isInterface && named.Obj().Exported()
	}
	return named, m.types[PackageType{Pkg: pkg.Path(), Name: named.Obj().Name()}]
}

// IsSensitiveBasic reports whether t is a sensitive named type
// whose underlying type is a basic kind (string, bool, numeric).
// Only such types reveal their actual content when passed by value to builtin print/println.
func (m Matcher) IsSensitiveBasic(t types.Type) bool {
	named, ok := m.SensitiveNamed(t)
	if !ok {
		return false
	}
	// Slices, pointers, structs, etc. either print header info or don't compile.
	_, isBasic := named.Underlying().(*types.Basic)
	return isBasic
}
