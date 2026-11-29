// Command lint-sensitive detects sensitive value leaks via fmt reflection
// and builtin print/println,
// and optionally checks that sensitive types implement the interfaces needed to stay redacted
// in JSON, text marshaling and fmt output.
package main

import (
	"flag"

	"golang.org/x/tools/go/analysis/singlechecker"

	"github.com/powerman/lint-sensitive/analyzer"
)

func main() {
	// Register -V before singlechecker,
	// so the framework's stub (which always prints "devel") is not installed;
	// we print the VCS-stamped version instead.
	flag.Var(versionFlag{}, "V", "print version and exit")

	singlechecker.Main(analyzer.NewFromFlags())
}
