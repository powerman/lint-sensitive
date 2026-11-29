package plugintest

import "fakeplugin"

// The diagnostics need all three settings:
// types makes fakeplugin.Secret a sensitive type,
// require-gostring makes it fail the check,
// and detect-fields enables the declaration check.
type holder struct {
	Secret fakeplugin.Secret // want "configured sensitive type fakeplugin.Secret does not guarantee GoString-level safety"
	secret fakeplugin.Secret // want "is reachable through an unexported field"
}
