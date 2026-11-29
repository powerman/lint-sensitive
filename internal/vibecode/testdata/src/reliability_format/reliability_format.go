package reliability_format

import (
	"fakecamo"
	"fakesensitive"
	"fakesecrecy"
)

// Type that fails format-level safety (no fmt.Formatter, no structural protection).
// Field is EXPORTED to avoid field-walk diagnostic.
type CheckSecret struct {
	X fakesecrecy.Secret[string] // want "configured sensitive type fakesecrecy.Secret does not guarantee format-level safety"
}

// Type that PASSES format-level safety (has fmt.Formatter).
type CheckString struct {
	X fakesensitive.String
}

// Type that PASSES format-level safety (structurally safe via **T).
type CheckRef struct {
	X fakesensitive.Ref[string]
}

// Type that PASSES format-level safety: the instance has *string, a *<non-compound>.
type CheckSinglePtrString struct {
	X fakesensitive.SinglePtr[string]
}

// Type that fails format-level safety: the instance has *struct{ a int }, a *<compound>.
type CheckSinglePtrStruct struct {
	X fakesensitive.SinglePtr[struct{ a int }] // want "configured sensitive type fakesensitive.SinglePtr does not guarantee format-level safety"
}

// Wrong-signature decoys and pointer-receiver-only methods do not count.

type CheckDecoy struct {
	X fakesensitive.Decoy // want "configured sensitive type fakesensitive.Decoy does not guarantee format-level safety"
}

type CheckPtrRecv struct {
	X fakesensitive.PtrRecv // want "configured sensitive type fakesensitive.PtrRecv does not guarantee format-level safety.*declared only on a pointer receiver.*: Format\\)"
}

// Types that PASS format-level safety: the qualifier is behind a named type
// or nested in an anonymous struct or array.

type CheckNamedFuncWrap struct {
	X fakesensitive.NamedFuncWrap
}

type CheckNestedRef struct {
	X fakesensitive.NestedRef
}

type CheckArrayRef struct {
	X fakesensitive.ArrayRef
}

// The zero-length array only makes the type not comparable and protects nothing,
// and the type has no fmt.Formatter.
type CheckNotComparable struct {
	X fakesensitive.NotComparable // want "configured sensitive type fakesensitive.NotComparable does not guarantee format-level safety"
}

// A qualifier next to an unrelated field does not make the type structurally protected.

type CheckDoublePtrAndOther struct {
	X fakesensitive.DoublePtrAndOther[string] // want "configured sensitive type fakesensitive.DoublePtrAndOther does not guarantee format-level safety"
}

type CheckCallback struct {
	X fakesensitive.Callback // want "configured sensitive type fakesensitive.Callback does not guarantee format-level safety"
}

// fakecamo.Secret is structurally protected once its hash field is ignored;
// Unlisted has the same shape, but its hash field counts.

type CheckCamo struct {
	X fakecamo.Secret[string]
}

type CheckCamoUnlisted struct {
	X fakecamo.Unlisted // want "configured sensitive type fakecamo.Unlisted does not guarantee format-level safety"
}
