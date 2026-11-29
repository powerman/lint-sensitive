package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestFlagsExposeTypes(t *testing.T) {
	t.Parallel()

	binary := buildBinary(t)

	cmd := exec.CommandContext(t.Context(), binary, "-flags")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("binary -flags: %v\n%s", err, out)
	}

	if !strings.Contains(string(out), `"Name": "types"`) {
		t.Fatalf("-flags JSON does not contain types\nGot:\n%s", out)
	}
}

// TestInvalidFlag verifies that a malformed -public is a usage error reported once,
// not a failure of every package.
func TestInvalidFlag(t *testing.T) {
	t.Parallel()

	binary := buildBinary(t)

	cmd := exec.CommandContext(t.Context(), binary, "-public=example.com/a.T", ".")
	cmd.Dir = filepath.Join(repoRoot(t), "example")
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("binary -public=example.com/a.T: %v, want exit code 2\n%s", err, out)
	}
	if n := strings.Count(string(out), `invalid public field "example.com/a.T"`); n != 1 {
		t.Errorf("the error is reported %d times, want 1\n%s", n, out)
	}
}

func TestExampleEndToEnd(t *testing.T) {
	t.Parallel()

	// The fields check reports 7 diagnostics, but only with -detect-fields:
	//   - 5 sensitive fields in leakDemo (unexported field leak)
	//   - 1 in innerStruct (reached via exported pointer dereference)
	//   - 1 for the exported pointer itself (non-Formatter pointer to compound)
	fieldChecks := []diagCheck{
		{fragment: `sensitive field "playground"`, want: 1},
		{fragment: `sensitive field "secrecy"`, want: 1},
		{fragment: `sensitive field "logfusc"`, want: 1},
		{fragment: `sensitive field "conceal"`, want: 1},
		{fragment: `sensitive field "secret"`, want: 2},
		{fragment: `sensitive field "P"`, want: 1},
	}
	// The rest is reported by default.
	checks := []diagCheck{
		// The builtin print check: 4 diagnostics (2 print + 2 println).
		// Use trailing space to distinguish "print " from "println".
		{fragment: `sensitive value passed to builtin print `, want: 2},
		{fragment: `sensitive value passed to builtin println`, want: 2},
		// The fmt check: 1 diagnostic (the fmt.Println of leakDemo).
		{fragment: `sensitive value of type main.leakDemo printed with %v exposes`, want: 1},
	}

	t.Run("default", func(t *testing.T) {
		t.Parallel()
		runExample(t, checks, fieldWants(fieldChecks, 0))
	})
	t.Run("detect-fields", func(t *testing.T) {
		t.Parallel()
		runExample(t, append(slices.Clone(checks), fieldChecks...), nil, "-detect-fields")
	})
}

type diagCheck struct {
	fragment string
	want     int
}

// fieldWants returns checks with the given want for every fragment of the field checks.
func fieldWants(checks []diagCheck, want int) []diagCheck {
	res := slices.Clone(checks)
	for i := range res {
		res[i].want = want
	}
	return res
}

// runExample runs the binary on example/ with the extra flags
// and verifies the count of every check, and that no other diagnostics are reported.
func runExample(t *testing.T, checks, absent []diagCheck, flags ...string) {
	t.Helper()

	binary := buildBinary(t)
	exampleDir := filepath.Join(repoRoot(t), "example")

	args := append([]string{"-types=github.com/powerman/lint-sensitive/example.Secret"}, flags...)
	cmd := exec.CommandContext(t.Context(), binary, append(args, ".")...)
	cmd.Dir = exampleDir
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()

	outStr := string(out)
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("binary failed: %v\n%s", err, outStr)
		}
		if exitErr.ExitCode() != 3 {
			t.Fatalf("binary exited with code %d, want 3\nOutput:\n%s", exitErr.ExitCode(), outStr)
		}
	}

	// Check total diagnostic count and each unique type's count.
	// This avoids the "presence not count" bug from duplicated Contains checks.
	checks = append(checks, absent...)
	totalWant := 0
	for _, c := range checks {
		totalWant += c.want
		got := strings.Count(outStr, c.fragment)
		if got != c.want {
			t.Errorf("%q: got %d occurrences, want %d", c.fragment, got, c.want)
		}
	}

	// Also verify total line count matches.
	// Each diagnostic is one line in the output,
	// followed by lines of its related information, which have a tab after the position.
	lines := strings.Split(strings.TrimSpace(outStr), "\n")
	var diagLines int
	for _, l := range lines {
		if strings.Contains(l, ": sensitive ") {
			diagLines++
		}
	}
	if diagLines != totalWant {
		t.Errorf("total diagnostics: got %d lines, want %d\nOutput:\n%s", diagLines, totalWant, outStr)
	}
}

// TestReliabilityFlagsEndToEnd verifies that -require-* flags
// parsed by the real binary produce their diagnostics.
// The example types satisfy the GoString and String levels,
// so -require-gostring and -require-string are covered
// only by the tests of analyzer and sensitivefields.
func TestReliabilityFlagsEndToEnd(t *testing.T) {
	t.Parallel()

	binary := buildBinary(t)
	exampleDir := filepath.Join(repoRoot(t), "example")

	tests := []struct {
		flag, want string
	}{
		{"require-marshal-json", "JSON marshal safety"},
		{"require-marshal-text", "text marshal safety"},
		{"require-format", "format-level safety"},
	}
	for _, tc := range tests {
		t.Run(tc.flag, func(t *testing.T) {
			t.Parallel()

			cmd := exec.CommandContext(t.Context(), binary,
				"-types=github.com/powerman/lint-sensitive/example.Secret",
				"-"+tc.flag,
				".",
			)
			cmd.Dir = exampleDir
			out, _ := cmd.CombinedOutput()
			if !strings.Contains(string(out), tc.want) {
				t.Errorf("-%s: output does not contain %q\n%s", tc.flag, tc.want, out)
			}
		})
	}
}

func TestVersionFlag(t *testing.T) {
	t.Parallel()

	binary := buildBinary(t)

	// -V=full must succeed and print "<progname> version <token> buildID=<hex>".
	out, err := exec.CommandContext(t.Context(), binary, "-V=full").CombinedOutput()
	if err != nil {
		t.Fatalf("binary -V=full: %v\n%s", err, out)
	}
	got := strings.TrimSpace(string(out))
	// Expect at least: name, "version", a non-empty version token.
	fields := strings.Fields(got)
	if len(fields) < 3 || fields[1] != "version" || fields[2] == "" {
		t.Fatalf("-V=full unexpected output: %q", got)
	}
	if strings.TrimSuffix(fields[0], ".exe") != "lint-sensitive" {
		t.Fatalf("-V=full progname missing: %q", got)
	}

	// -V with an unsupported value must fail, not panic.
	out, err = exec.CommandContext(t.Context(), binary, "-V=bogus").CombinedOutput()
	if err == nil {
		t.Fatalf("-V=bogus expected non-zero exit, got success:\n%s", out)
	}
	if !strings.Contains(string(out), "use -V=full") {
		t.Fatalf("-V=bogus missing hint 'use -V=full':\n%s", out)
	}
}

func buildBinary(t *testing.T) string {
	t.Helper()

	dir := repoRoot(t)
	binary := filepath.Join(t.TempDir(), "lint-sensitive")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	cmd.Dir = dir
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err != nil {
		t.Fatalf("go build: %v", err)
	}
	return binary
}

func repoRoot(t *testing.T) string {
	t.Helper()

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for dir := wd; dir != "/"; dir = filepath.Dir(dir) {
		gomod := filepath.Join(dir, "go.mod")
		_, err := os.Stat(gomod)
		if err == nil {
			return dir
		}
	}
	t.Fatalf("could not find repo root from %s", wd)
	return ""
}
