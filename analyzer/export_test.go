package analyzer //nolint:testpackage // Must be in package analyzer to reach the unexported tables.

import (
	"maps"

	"github.com/powerman/lint-sensitive/internal/vibecode/sensitivetest"
)

// The fake test types have no real import path, but they emulate known types.
func init() {
	maps.Copy(revealingMethods, sensitivetest.Revealing())
	maps.Copy(publicFields, sensitivetest.Public())
}
