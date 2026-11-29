package analyzer

import (
	"slices"
	"testing"

	"github.com/powerman/lint-sensitive/internal/vibecode"
	"github.com/powerman/lint-sensitive/internal/vibecode/levelcheck"
)

// wantDefaultPackages and wantDefaultTypes are the expected classification of
// defaultTypes into package-only and type-qualified entries. They are spelled out
// independently of vibecode.ParseTypeEntry (rather than re-deriving them with the same parse rule)
// so the tests can catch a misclassified or malformed default entry.
// Keep in sync with defaultTypes in analyzer.go; the guard in TestVibecodeConfigDefaults
// fails if a default is added or removed without updating these.
var (
	wantDefaultPackages = []string{
		"github.com/powerman/sensitive",
		"github.com/go-playground/sensitive",
	}
	wantDefaultTypes = []vibecode.PackageType{
		{Pkg: "github.com/negrel/secrecy", Name: "Secret"},
		{Pkg: "github.com/angusgmorrison/logfusc", Name: "Secret"},
		{Pkg: "github.com/rsjethani/secret/v2", Name: "Text"},
		{Pkg: "github.com/rsjethani/secret/v3", Name: "Text"},
		{Pkg: "github.com/shoenig/go-conceal", Name: "Text"},
		{Pkg: "github.com/shoenig/go-conceal", Name: "Bytes"},
		{Pkg: "github.com/rbranson/camo", Name: "Secret"},
	}
)

// mustVibecodeConfig is newVibecodeConfig for a valid cfg.
func mustVibecodeConfig(t *testing.T, cfg Config) vibecode.Config {
	t.Helper()

	vcfg, err := newVibecodeConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return vcfg
}

func TestVibecodeConfigDefaults(t *testing.T) {
	t.Parallel()

	if len(wantDefaultPackages)+len(wantDefaultTypes) != len(defaultTypes) {
		t.Fatalf("test expectations out of sync with defaultTypes (%d entries): "+
			"update wantDefaultPackages/wantDefaultTypes", len(defaultTypes))
	}

	vcfg := mustVibecodeConfig(t, Config{})

	if !sameSet(vcfg.Packages, wantDefaultPackages) {
		t.Errorf("packages = %v, want %v", vcfg.Packages, wantDefaultPackages)
	}
	if !sameSet(vcfg.Types, wantDefaultTypes) {
		t.Errorf("types = %v, want %v", vcfg.Types, wantDefaultTypes)
	}
}

// sameSet reports whether a and b have the same elements, in any order.
func sameSet[T comparable](a, b []T) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(x T) bool { return !slices.Contains(b, x) })
}

func TestVibecodeConfigDebugTypes(t *testing.T) {
	t.Parallel()

	if !mustVibecodeConfig(t, Config{DebugTypes: true}).DebugTypes {
		t.Error("DebugTypes did not reach vibecode.Config")
	}
}

func TestVibecodeConfigNoDefaults(t *testing.T) {
	t.Parallel()

	vcfg := mustVibecodeConfig(t, Config{NoDefaultTypes: true})
	if len(vcfg.Packages) != 0 || len(vcfg.Types) != 0 {
		t.Errorf("expected no types with NoDefaultTypes, got %v, %v", vcfg.Packages, vcfg.Types)
	}
}

func TestVibecodeConfigCustomTypes(t *testing.T) {
	t.Parallel()

	vcfg := mustVibecodeConfig(t, Config{Types: []string{"my/pkg", "other/lib.Secret"}})
	for _, p := range append([]string{"my/pkg"}, wantDefaultPackages...) {
		if !slices.Contains(vcfg.Packages, p) {
			t.Errorf("package %q not in %v", p, vcfg.Packages)
		}
	}
	if !slices.Contains(vcfg.Types, vibecode.PackageType{Pkg: "other/lib", Name: "Secret"}) {
		t.Errorf("other/lib.Secret not in %v", vcfg.Types)
	}
	if !slices.Contains(vcfg.Types, wantDefaultTypes[0]) {
		t.Error("defaults lost after merge")
	}
}

func TestVibecodeConfigNoDefaultsWithCustom(t *testing.T) {
	t.Parallel()

	vcfg := mustVibecodeConfig(t, Config{NoDefaultTypes: true, Types: []string{"my/pkg"}})
	if !slices.Equal(vcfg.Packages, []string{"my/pkg"}) || len(vcfg.Types) != 0 {
		t.Errorf("got %v, %v, want only package my/pkg", vcfg.Packages, vcfg.Types)
	}
}

func TestVibecodeConfigEntrySyntax(t *testing.T) {
	t.Parallel()

	tests := []struct {
		entry   string
		wantPkg string // Empty means no package entry expected.
		wantT   vibecode.PackageType
	}{
		{entry: "github.com/foo", wantPkg: "github.com/foo"},
		{entry: "github.com/foo.String", wantT: vibecode.PackageType{Pkg: "github.com/foo", Name: "String"}},
		{entry: "github.com/foo/v2", wantPkg: "github.com/foo/v2"},
		{entry: "github.com/foo/v2.Secret", wantT: vibecode.PackageType{Pkg: "github.com/foo/v2", Name: "Secret"}},
		{entry: "my/pkg.lower", wantPkg: "my/pkg.lower"},
		{entry: "my/pkg.Secret", wantT: vibecode.PackageType{Pkg: "my/pkg", Name: "Secret"}},
		{entry: "my/pkg.START", wantT: vibecode.PackageType{Pkg: "my/pkg", Name: "START"}},
		{entry: "my/pkg._Secret", wantPkg: "my/pkg._Secret"}, // Underscore is not upper.
		{entry: "Secret", wantPkg: "Secret"},                 // No slash, single word, lowercase = pkg.
		{entry: "Secret.Type", wantT: vibecode.PackageType{Pkg: "Secret", Name: "Type"}},
		{entry: "example.Com/secrets", wantPkg: "example.Com/secrets"}, // Dot in the domain.
		{entry: "my/pkg.ñame", wantPkg: "my/pkg.ñame"},                 // 0xC3 is not an upper-case byte.
		{entry: "my/pkg.Ñame", wantT: vibecode.PackageType{Pkg: "my/pkg", Name: "Ñame"}},
		{entry: "my/pkg.Handle[string]", wantPkg: "my/pkg.Handle[string]"},
		{entry: "gopkg.in/yaml.v3", wantPkg: "gopkg.in/yaml.v3"},
	}

	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			t.Parallel()

			vcfg := mustVibecodeConfig(t, Config{NoDefaultTypes: true, Types: []string{tt.entry}})
			switch {
			case tt.wantPkg != "":
				if !slices.Equal(vcfg.Packages, []string{tt.wantPkg}) || len(vcfg.Types) != 0 {
					t.Errorf("got %v, %v, want only package %s", vcfg.Packages, vcfg.Types, tt.wantPkg)
				}
			default:
				if !slices.Equal(vcfg.Types, []vibecode.PackageType{tt.wantT}) || len(vcfg.Packages) != 0 {
					t.Errorf("got %v, %v, want only type %v", vcfg.Packages, vcfg.Types, tt.wantT)
				}
			}
		})
	}
}

func TestParsePublicField(t *testing.T) {
	t.Parallel()

	tests := []struct {
		entry     string
		wantType  string
		wantField string
		wantErr   bool
	}{
		{"a/b.T.F", "a/b.T", "F", false},
		{"a/b.T.f", "a/b.T", "f", false},
		{"gopkg.in/yaml.v3.Node.Value", "gopkg.in/yaml.v3.Node", "Value", false},
		{"a/b.T", "", "", true},
		{"T.F", "", "", true},
		{".T.F", "", "", true},
		{"a/b.t.F", "", "", true},
		{"a/b.T.", "", "", true},
		{"a/b.T.1", "", "", true},
		{"a/b", "", "", true},
		{"", "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			t.Parallel()
			typ, field, err := parsePublicField(tt.entry)
			if (err != nil) != tt.wantErr || typ != tt.wantType || field != tt.wantField {
				t.Errorf("parsePublicField(%q) = %q, %q, %v, want %q, %q, error=%v",
					tt.entry, typ, field, err, tt.wantType, tt.wantField, tt.wantErr)
			}
		})
	}
}

// TestVibecodeConfigPublic verifies that user entries are merged with the built-in ones
// and do not modify the built-in table.
func TestVibecodeConfigPublic(t *testing.T) {
	t.Parallel()

	vcfg := mustVibecodeConfig(t, Config{
		NoDefaultTypes: true,
		PublicFields:   []string{"a/b.T.F", "a/b.T.G", "github.com/rbranson/camo.Secret.extra"},
	})
	if got := vcfg.Public["a/b.T"]; !slices.Equal(got, []string{"F", "G"}) {
		t.Errorf("public[a/b.T] = %v, want [F G]", got)
	}
	if got := vcfg.Public["github.com/rbranson/camo.Secret"]; !slices.Equal(got, []string{"hash", "extra"}) {
		t.Errorf("public[camo.Secret] = %v, want [hash extra]", got)
	}
	if got := publicFields["github.com/rbranson/camo.Secret"]; !slices.Equal(got, []string{"hash"}) {
		t.Errorf("built-in table was modified: %v", got)
	}

	_, err := newVibecodeConfig(Config{PublicFields: []string{"a/b.T.F", "a/b.T"}})
	if err == nil {
		t.Error("malformed entry: err = nil, want error")
	}
}

// TestNewConfigs verifies that every setting of Config reaches the check which uses it.
func TestNewConfigs(t *testing.T) {
	t.Parallel()

	c, err := newConfigs(Config{
		SkipTests:          true,
		SkipGenerated:      true,
		DetectFields:       true,
		RequireMarshalJSON: true,
		RequireMarshalText: true,
		RequireFormat:      true,
		RequireGoString:    true,
		RequireString:      true,
	})
	if err != nil {
		t.Fatal(err)
	}

	skip := vibecode.Skip{Tests: true, Generated: true}
	if c.fields.Skip != skip || c.prints.Skip != skip || c.format.Skip != skip {
		t.Errorf("skip = %+v, %+v, %+v, want %+v for all", c.fields.Skip, c.prints.Skip, c.format.Skip, skip)
	}
	if !c.fields.DetectFields {
		t.Error("DetectFields did not reach sensitivefields")
	}
	want := levelcheck.Config{MarshalJSON: true, MarshalText: true, Format: true, GoString: true, String: true}
	if c.fields.Levels != want {
		t.Errorf("levels = %+v, want %+v", c.fields.Levels, want)
	}
}
