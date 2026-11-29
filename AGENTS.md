# General rules for the project

## Project Context (Reference)

`lint-sensitive` is a Go static analyzer (`golang.org/x/tools/go/analysis`)
which reports places where `fmt` reflection or builtin `print`/`println`
bypass the redaction of sensitive-value types,
and optionally checks that sensitive types implement the interfaces
required by `-require-*` flags.
It ships as a binary (`main.go`, `singlechecker`), a golangci-lint module plugin (`plugin/`)
and a library (`analyzer/`).

Read [ARCHITECTURE.md](ARCHITECTURE.md) before changing analyzer logic:
it is the authoritative description of the protection model,
the exact `fmt` rules the walk follows, type classification and reliability levels.
User-facing behaviour (flags, supported libraries, plugin settings) is in [README.md](README.md).
Keep both in sync with behaviour changes.

### Structure

| Path                                      | Responsibility                                                                       |
| ----------------------------------------- | ------------------------------------------------------------------------------------ |
| `main.go`                                 | The `lint-sensitive` binary: `singlechecker` over `analyzer.NewFromFlags`.           |
| `version_flag.go`                         | The `-V=full` flag required by `go vet`.                                             |
| `plugin/`                                 | The golangci-lint module plugin: `.golangci.yml` settings to `analyzer.Config`.      |
| `analyzer/analyzer.go`                    | `Config`, its constructors, the data about known libraries, and the split by checks. |
| `analyzer/flags.go`                       | The flags of the analyzer, bound to the fields of `Config`.                          |
| `internal/vibecode/sensitive/matcher.go`  | `Matcher` (matching configured types) and `Checker` (per-pass state).                |
| `internal/vibecode/sensitive/skip.go`     | `Skip`: diagnostics in test and generated files.                                     |
| `internal/vibecode/sensitive/methods.go`  | Method-set queries: does a type have `Format`, `String`, `GoString`, `Marshal*`.     |
| `internal/vibecode/sensitive/classify.go` | `TypeClass`: what protects one sensitive type; structural and opaque checks.         |
| `internal/vibecode/sensitive/walk.go`     | The walk: does `fmt` reach the content of a sensitive type from a given field.       |
| `internal/vibecode/sensitive/verb.go`     | `Verb` and `LeaksAsArg`: which methods and pointers fmt uses for a verb.             |
| `internal/vibecode/levelcheck/`           | The optional reliability levels (`-require-*`), part of `sensitivefields`.           |
| `internal/vibecode/sensitivefields/`      | The `sensitivefields` check: runs the walk for every struct field (opt-in).          |
| `internal/vibecode/sensitiveprint/`       | The `sensitiveprint` check: builtin `print`/`println`.                               |
| `internal/vibecode/sensitivefmt/`         | The `sensitivefmt` check: finds print calls and the verb of each argument.           |
| `internal/vibecode/fmtparse/`             | `Parse`: operations of a format string, a port of `doPrintf` of the fmt package.     |
| `internal/vibecode/sensitivetest/`        | Test support: fake known-library data and the shared `testdata/` of the checks.      |

- `internal/vibecode/sensitive` is the shared core (matcher, classification, walk, verb rules);
  the checks `sensitivefields`, `sensitivefmt`, `sensitiveprint` and `levelcheck`
  depend only on the core, never on each other.

### Lifecycle and configuration

- The `analyzer` package owns the configuration and the data about known libraries
  (default types, revealing methods, public fields).
  It parses `Config`
  and gives every check its own part of it, in the format that check needs:
  `sensitivefields.Config`, `sensitiveprint.Config`, `sensitivefmt.Config`.
  The packages in `internal/vibecode` know nothing about `analyzer.Config`.
- All checks share one configuration, so they run in one analyzer `sensitive`,
  like the checks of most golangci-lint linters:
  separate analyzers would each need their own flags
  or an extra analyzer which shares the configuration.
- `New` takes the final `Config`, so it resolves it and builds the configurations of the checks at once,
  and its analyzer has no flags.
  The golangci-lint plugin and other library users need nothing else.
- `NewFromFlags` binds the flags of its analyzer to the fields of a zero `Config`.
  The driver (`singlechecker`, `multichecker`, `go vet`)
  sets them after `NewFromFlags` but before the first pass,
  so the `Config` is resolved and the configurations of the checks are built
  when the analyzer first runs.
  An error of `Config.Resolve` is then returned by every pass,
  so the flags of the lists validate their values too:
  an invalid value is a usage error and not a failure of every package.
- The configuration is shared between passes, so it holds no per-pass state.
  The set of generated files, for example, is computed once per pass by `Skip.NewShouldCheck`.
- A `Checker` is the per-pass state of a check.
  Its caches are keyed by type identity, which is exact only within one pass,
  so a `Checker` must not outlive its pass.
  A process-wide cache would keep the types of every pass alive in long-running drivers
  (`gopls`, golangci-lint daemons),
  and a string key cannot tell apart local types of different functions which share a name.
- The declaration check of `sensitivefields` (the walk for every struct field) is off by default:
  it reports latent paths which nothing prints, and golangci-lint does not accept detectors.
  `-detect-fields` (`Config.DetectFields`) turns it on;
  the `-require-*` levels do not depend on it.
- With `-debug-types` the classification of each sensitive type is printed to stderr once.
  The key is the whole line, which includes the type arguments,
  so instances of one generic type with different classification are all printed,
  while the same type seen in several packages is printed only once.
  The configuration is built once, so all packages share one set of printed lines.
- The golangci-lint plugin has no skip-tests, skip-generated and debug-types settings:
  golangci-lint excludes tests and generated files with `linters.exclusions`,
  and writing to stderr does not fit it.
  The settings keys match the flags of the binary,
  but the lists are YAML lists instead of comma-separated strings.

### Commands

Use these commands for corresponding tasks:

- `mise run` — default task, runs: fmt, lint and test.
- `mise run fmt` / `mise run lint` / `mise run test` — one stage only.
- `go test -run TestName ./...` — run single test.

CI also runs tests natively on Windows, macOS and Linux ARM64,
but locally only compilation for Windows is checked (`lint:go-compile-windows`):
keep tests independent of path separators and line endings.

### Tests

- Checks are tested with `analysistest` and `// want "regexp"` comments
  in packages under `internal/vibecode/testdata/src/`.
  This testdata is shared by all checks and by `analyzer/` tests,
  and uses fake library packages (`fakesensitive`, `fakeconceal`, …)
  whose known-library data lives in `internal/vibecode/sensitivetest`.
  A new testdata package usually needs a new test case naming it.
- Each check has its own tests, which run it with a `Config` of its own;
  the tests of `analyzer` run the whole chain from `Config` and flags.
- `internal/vibecode/sensitive/leaks_oracle_internal_test.go` prints the value shapes of
  `testdata/oracle` with the real `fmt` under many verbs
  and compares the output with the leak decision of the analyzer.
  When it disagrees, the analyzer is wrong about `fmt`, not the oracle.
- `example/` is a separate Go module (with its own `go.mod`)
  used by `TestExampleEndToEnd` in `main_test.go`,
  which asserts exact diagnostic counts:
  changing `example/main.go` requires updating those counts.

## Mandatory Rules

### Contribution Requirements

- Write code comments and documentation in English.
- Documentation describes the current state of the project,
  not the history of its changes or code which no longer exists.
- When a check fails, fix the cause, whether it is in the code or in the test itself.
  Suppress a linter warning only when it is a false positive,
  ignores the specifics of the current implementation,
  or its fix would make the code worse;
  suppress it narrowly (a specific rule at a specific place) and state the reason next to it.
  When the cause cannot be fixed within the task,
  report it instead of skipping the test or silencing the linter.

### Unreviewed code

`**/vibecode/` holds code which no human reviews, like a vendored dependency.

- All rules of the project (linters, tests, conventions) apply to it.
- Don't use its code as an example for code outside it.
- Prefer code without I/O of its own where the task allows:
  it reaches files, network and processes only through interfaces passed by reviewed code,
  because I/O brings non-functional requirements, which need a review.
  Rules `vibecode*` of depguard in `.golangci.yml` show how well it works in practice;
  ask the owner before allowing a denied import by an exclusion.

## Conventions

- Commit messages and PR titles follow Conventional Commits (checked by commitlint).
- `CHANGELOG.md` and releases are generated from commits by git-cliff, do not edit it by hand.
- The linter deliberately has no `//nolint`-style suppression directive; do not add one.
- `.copier-answers.yml` and the shared parts of `mise.toml`, `.golangci.yml` and workflows
  come from a Copier template; keep local changes to them minimal.
