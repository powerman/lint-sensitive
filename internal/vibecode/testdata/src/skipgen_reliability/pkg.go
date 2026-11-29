package skipgen_reliability

import "fakesecrecy"

type Shared struct {
	X fakesecrecy.Secret[string] // want "configured sensitive type fakesecrecy.Secret does not guarantee format-level safety"
}
