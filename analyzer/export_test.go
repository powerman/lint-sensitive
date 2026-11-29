package analyzer //nolint:testpackage // Must be in package analyzer to reach the unexported tables.

import (
	"maps"

	"github.com/powerman/lint-sensitive/internal/vibecode/vibetest"
)

// The fake test types have no real import path, but they emulate known types.
func init() {
	maps.Copy(revealingMethods, vibetest.Revealing())
	maps.Copy(publicFields, vibetest.Public())
}
