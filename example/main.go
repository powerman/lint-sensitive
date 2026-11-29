// Command example demonstrates sensitive value leaks through fmt reflection
// and builtin print/println across all default-supported libraries and a
// custom sensitive type.
//
// Run the linter over this directory:
//
//	lint-sensitive -types=github.com/powerman/lint-sensitive/example.Secret ./...
package main

import (
	"fmt"

	"github.com/angusgmorrison/logfusc"
	playgroundSensitive "github.com/go-playground/sensitive"
	"github.com/negrel/secrecy"
	powermanSensitive "github.com/powerman/sensitive"
	"github.com/rbranson/camo"
	"github.com/rsjethani/secret/v2"
	secretv3 "github.com/rsjethani/secret/v3"
	"github.com/shoenig/go-conceal"
)

// Secret is a project-specific sensitive string type.
type Secret string

func (s Secret) Format(f fmt.State, verb rune) { fmt.Fprint(f, "[redacted]") }

// Public is a non-sensitive type in the same package.
type Public string

// leakDemo groups all leakable types as unexported fields.
// Fields 1-5 are sensitive (caught by the linter). Field 6 is NOT sensitive
// and should NOT be flagged — demonstrating type-level granularity.
// Fields 7-11 use [sensitive.Ref], [sensitive.Handle], [secret.Text], [secretv3.Text]
// and [camo.Secret]
// which protect against fmt reflection — also NOT flagged.
// Printed with %v, fields 1, 3 and 5 leak their raw values,
// because reflection on unexported fields bypasses Stringer/Formatter.
// The pointers in fields 2 and 4 print as addresses under %v,
// but leak under a verb like %s.
type leakDemo struct {
	playground  playgroundSensitive.String // leak:
	secrecy     *secrecy.Secret[string]    // leak:
	logfusc     logfusc.Secret[string]     // leak:
	conceal     *conceal.Text              // leak:
	secret      Secret                     // leak:
	public      Public
	ref         powermanSensitive.Ref[string]    // no-leak: **T reflection-proof
	handle      powermanSensitive.Handle[string] // no-leak: *string (non-compound)
	rsjethani   secret.Text                      // no-leak: *string fields print as an address
	rsjethaniV3 secretv3.Text                    // no-leak: *string fields print as an address
	camo        camo.Secret[string]              // no-leak: unsafe.Pointer
}

// innerStruct contains an unexported sensitive field.
// Used to demonstrate leaks via exported pointer to a compound type.
type innerStruct struct {
	secret playgroundSensitive.String
	public Public
}

// leakViaPointer demonstrates the second kind of leak:
// an exported pointer to a compound type (struct).
// Under a verb like %s, fmt triggers badVerb on the non-Formatter *innerStruct pointer,
// dereferences the struct, and accesses unexported fields without Format().
type leakViaPointer struct {
	P *innerStruct // exported pointer to compound → badVerb dereferences it
}

func main() {
	// Unexported field leak: the sensitive values which are not behind a pointer are printed raw.
	fmt.Println(leakDemo{
		playground:  "value protected by go-playground/sensitive.String",
		secrecy:     secrecy.NewSecret("value protected by negrel/secrecy.Secret"),
		logfusc:     logfusc.NewSecret("value protected by logfusc.Secret"),
		conceal:     conceal.New("value protected by go-conceal.Text"),
		secret:      "value protected by Secret (declared in main)",
		public:      "value protected by Public (not sensitive)",
		ref:         powermanSensitive.New("value protected by Ref from fmt reflection"),
		handle:      powermanSensitive.Make("value protected by Handle from fmt reflection"),
		rsjethani:   secret.NewText("value protected by rsjethani/secret.Text"),
		rsjethaniV3: secretv3.New("value protected by rsjethani/secret/v3.Text"),
		camo:        camo.Obscure("value protected by camo.Secret"),
	})

	// Pointer-to-compound leak: %v prints the pointer as an address,
	// but %s would dereference it and leak; -detect-fields reports the field.
	fmt.Println(leakViaPointer{
		P: &innerStruct{
			secret: "value protected by go-playground/sensitive.String",
			public: "value protected by Public (not sensitive)",
		},
	})

	// Builtin print/println also leak sensitive basic-kind-by-value types.
	{
		var s playgroundSensitive.String = "value protected by go-playground/sensitive.String"
		print(s)   // leak:
		println(s) // leak:
	}
	{
		var s Secret = "value protected by Secret (declared in main)"
		print(s)   // leak:
		println(s) // leak:
	}
}
