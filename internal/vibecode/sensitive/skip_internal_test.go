package sensitive

import (
	"go/token"
	"testing"

	"golang.org/x/tools/go/analysis"
)

func TestInTestFile(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	plain := fset.AddFile("/path/to/foo.go", -1, 100)
	testFile := fset.AddFile("/path/to/foo_test.go", -1, 100)

	pass := &analysis.Pass{Fset: fset}

	if inTestFile(pass, plain.Pos(0)) {
		t.Error("foo.go should not be reported as a test file")
	}
	if !inTestFile(pass, testFile.Pos(0)) {
		t.Error("foo_test.go should be reported as a test file")
	}

	// Test with nil position (fileset lookup returns nil).
	// A position beyond all files should map to nil File.
	if inTestFile(pass, token.Pos(0)) {
		t.Error("pos 0 should not be in any file")
	}
}
