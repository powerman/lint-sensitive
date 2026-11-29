package skiptests_reliability

import "fakesecrecy"

// Shared uses a type that pkg_test.go uses too.
type Shared struct {
	X fakesecrecy.Secret[string] // want "configured sensitive type fakesecrecy.Secret does not guarantee format-level safety"
}
