# gotcha

`gotcha` is a static analyzer for Go that catches concurrency bugs, resource
leaks, unsafe memory usage, common API mistakes, and security vulnerabilities
without requiring code annotations.

It is designed for low false positives: when `gotcha` cannot be sure a pattern
is a bug, it stays quiet. A clean report does not guarantee bug-free code, so
continue running `go test -race`. The two find different races: `gotcha` also
examines code that no test runs, and the race detector sees what the code alone
does not show.

## What it checks

| Module | What it finds |
| --- | --- |
| `locks` | Unlocked struct field accesses, writes under `RLock`, deadlocks, lock-order inversions, double/mismatched/missing unlocks |
| `races` | Data races across goroutines and HTTP/RPC handlers, channel close/send races, `sync.Pool` and `sync.WaitGroup` misuse, mixed atomic access |
| `unsafe` | Pointer alignment and bounds issues, misaligned 64-bit atomic operations, read-only string mutations |
| `leaks` | Goroutine and resource leaks (HTTP bodies, files, DB rows/txs), `defer` in loops, error-handling bugs, common standard library / framework mistakes |
| `security` | SQL/command/path injection, archive path traversal, hardcoded or missing secrets, weak auth/CORS/redirect checks, DoS via unbounded allocations |

See [docs/rules.md](docs/rules.md) for the complete rule catalog, or run
`gotcha explain` from the CLI.

## Install

Requires Go 1.26 or later.

```sh
go install github.com/ryanfowler/gotcha@latest
```

## Quick start

Run `gotcha` on an entire module so it can perform whole-program analysis across
packages:

```sh
gotcha ./...
```

Given a function with a data race:

```go
package demo

func Sum(values []int) int {
	total := 0
	go func() {
		for _, v := range values {
			total += v
		}
	}()
	return total
}
```

`gotcha` reports the defect, its confidence and impact, the execution steps, and
how to fix it:

```text
error    goroutine-race · proven · wrong result in library code
  data race on total
  sum.go:10:9 in Sum

   5 │ go func() {
     │ ~~ 1 goroutine starts
   6 │     for _, v := range values {
   7 │         total += v
     │         ^^^^^ 2 total written in the goroutine
     ⋮
  10 │ return total
     │        ^^^^^ 3 total read after the goroutine starts

  why  The goroutine runs sum.go:7 at the same time as, or after, its starter
       runs sum.go:10.
  fix  Hold one mutex for both accesses, send the value on a channel, or wait
       for the goroutine before the next access.

────────────────────────────────────────────────────────────────────────────────
✖ 1 error in 1 file · 1 proven · 1 package · 0.4s

  tip: "gotcha explain <rule>" describes a rule and how to ignore a finding
```

Package patterns follow the `go` command (default: `.`). Flags follow POSIX/GNU
conventions: `--format=json` or `--format json`, short flags `-f`, `-j`, `-o`,
`-h`, boolean values via `=` (e.g. `--cache=false`), flags in any order, and
`--` to end flags. Run `gotcha -h` to see all options.

## Selecting rules

All five modules run by default. Rules fall into three tiers:

- **Default**: run automatically and designed not to report correct code. If a
  default rule flags correct code, please [open an issue](https://github.com/ryanfowler/gotcha/issues).
- **If supported**: `unlocked-access-outlier`, `protected-data`, and
  `mixed-atomic-access` run by default but only report findings backed by
  whole-program evidence. Naming one in `--enable` reports all of its findings.
- **Opt-in**: catch suspicious patterns that may be intentional; run only when
  explicitly named in `--enable` or with `--enable=all`.

Use `gotcha explain` to list all rules and `gotcha explain <rule>` to inspect a
specific rule.

```sh
# Run a single module
gotcha --enable=races ./...
gotcha --enable=security ./...

# Disable a specific rule
gotcha --disable=atomic-align-32 ./...

# Run default modules plus an opt-in rule
gotcha --enable=locks,races,unsafe,leaks,security,shadowed-error ./...

# Run every rule, including opt-in rules
gotcha --enable=all ./...

# Include _test.go files or custom build tags
gotcha --include-tests --tags=integration,sqlite ./...
```

## Understanding findings

Every finding includes metadata to help you prioritize fixes (shown in `pretty`,
`text`, `json`, `sarif`, and the web UI):

- **Confidence**:
  - `proven` — the code allows at least one real run in which the bug happens,
    and gotcha can describe that run. The input or the setting that leads to it
    can be rare.
  - `likely` — gotcha sees a specific reason that possibly excludes the run, or
    cannot follow a part of the code. The `if` notes list these assumptions: if
    one of them is false for your program, the code is safe.
  - `unsupported` — hidden by default; lacks whole-program evidence, only a
    name in your code (such as `pauseSeconds`) suggests the defect, no code
    calls the function, the code is a check for a failure that often cannot occur,
    the rule is marked `(if proven)` in the list of
    rules and the finding has no proof, or the finding is in a test and usually
    has no effect there (see below). Use `--confidence=unsupported` to include these.
- **Consequence**: `crash`, `deadlock`, `corruption`, `vulnerability`,
  `wrong-result`, or `leak`.
- **Exposure**: where the code is reached from (`request-handler`, `background`,
  `library`, `command`, `startup`, or `test`).

gotcha uses all the code of the module to find the calls of a function: also
files for other systems, build tags, and nested modules. Other modules can call
what a package exports, if the package is not `internal`. gotcha does not see a
module outside of the directory of your module that imports your `internal`
packages, such as a module in a different repository. Go permits this if its
module path starts with yours.

Calls in tests count only with `--include-tests`. Thus a default run does not
report a defect in code that only tests use, such as a helper for tests in an
`internal` package. Use `--include-tests` to see these findings.

Some defects usually have no practical effect in a test, such as a file that
stays open until the test program ends. Thus `--include-tests` hides the findings
of `resource-leak`, `http-body-leak`, `unchecked-iteration-error`, and
`header-after-reply` in `_test.go` files, also the proven ones. The summary counts
them. To see them, use `--confidence=unsupported`, or name the rule, for example
`--enable=locks,races,unsafe,leaks,security,resource-leak`.

If the module has a command, a file that uses a type for tests, such as
`testing.TB`, is also test code. A default run then shows a finding in this file
only if a command leads to the function, or if the function has its name in a
file that gotcha did not read. This rule does not apply to a package `main`. A
module without a command keeps all these findings.

The `text` and `pretty` formats put the findings in the order of their priority:

1. Errors come before warnings.
2. `proven` comes before `likely`, and `likely` comes before `unsupported`.
3. More severe consequences come first, in the order of the list above.
4. More exposed code comes first: `request-handler`, `background`, `library`,
   `command`, `startup`, and then `test`.

Findings that are equal in all four stay in the order of their files and lines.
`text` starts with the most important finding. `pretty` ends with it, because a
terminal shows the end of the output. The order hides no finding. `json`, `sarif`,
and the web UI keep the order of files and lines.

For an initial triage pass on a large codebase, start with proven findings:

```sh
gotcha --confidence=proven ./...
```

> **Tip:** Run `gotcha` on `./...` (including `main` packages) rather than a
> single package. Whole-program analysis tracks request handlers, background
> goroutines, and shared objects across packages to prove real concurrency bugs
> and filter out unreachable ones.

## Adopting gotcha

### Baselines

Use a baseline file to accept existing findings and only fail on new ones.
Baselines do not depend on line numbers, so they stay valid as code moves.
A baseline has one entry for each field that a `write-under-rlock` finding names, so
a write to a different field is still reported.

```sh
# Snapshot current findings
gotcha --write-baseline=gotcha-baseline.json ./...

# Report only new findings
gotcha --baseline=gotcha-baseline.json ./...
```

### Checking only changed files

In CI or during development, use `--diff-base` or `--changed-files` to analyze
the full module (preserving cross-package analysis) while reporting only
findings that touch modified files:

```sh
gotcha --diff-base=origin/main ./...
gotcha --changed-files=pkg/a.go,pkg/b.go ./...
```

A finding is reported if either its primary location or any of its evidence
steps is in a changed file.

### Inline ignores

Suppress a specific finding with a `//gotcha:ignore` comment on the reported
line or directly above it. Specify a comma-separated list of rule IDs (or
`all`) and an optional reason:

```go
//gotcha:ignore unlocked-access-outlier read-only after startup
return s.count
```

A `write-under-rlock` finding can name several fields that a function writes under one
read lock. A comment removes only the write on its line from the finding.

### Suggested fixes

Pass `--fix` to automatically apply safe, mechanical fixes (for rules such as
`mixed-atomic-access`, `trim-cutset`, `decimal-file-mode`,
`swapped-error-target`, `wrong-letter-case`, `error-as-json`, and
`ignored-tag-option`):

```sh
gotcha --fix ./...
```

Fixes are applied after baseline, inline-ignore, and diff filtering, formatted
with `gofmt`, and never touch generated or cgo files. If a file changed after the
analysis, or if gotcha has no permission to write it, gotcha leaves the file as it is
and prints a warning. `--fix` cannot be combined with `--write-baseline`.

## Configuration

`gotcha` automatically loads `.gotcha.json` from the working directory or any
parent directory up to the Git repository root. Override with `--config=path`
or disable with `--config=""`.

CLI flags override config values (note that `--enable` does not clear a
`disable` list from `.gotcha.json`; pass `--disable=""` to clear it).

```json
{
  "enable": ["locks", "races", "unsafe", "leaks", "security"],
  "disable": ["atomic-align-32"],
  "include_tests": false,
  "tags": ["integration"],
  "min_accesses": 4,
  "dominance_ratio": 0.75,
  "confidence": "likely",
  "jobs": 4,
  "baseline": "gotcha-baseline.json",
  "format": "auto",
  "color": "auto",
  "cache": true,
  "cache_dir": ".gotcha-cache"
}
```

Relative `baseline` and `cache_dir` paths are resolved relative to the config
file's directory.

### Caching and parallelism

`gotcha` caches per-package results on disk (default: `os.UserCacheDir()/gotcha`)
so repeated runs skip unchanged packages. Persist this directory in CI for
faster builds.

On macOS, Linux, and the BSD systems, a later run does not open a source file whose
size, modification time, change time, and inode are the same. For patterns that are
directories, such as `./...`, it also uses the package list of the earlier run. It
makes a new list if a source file is new or missing, or if an import, a build
constraint, a file such as `go.mod`, or a setting of the Go command changed.

- Configure the cache directory with `--cache-dir=path`, `GOTCHA_CACHE=path`,
  or `cache_dir` in `.gotcha.json` (precedence: flags > `GOTCHA_CACHE` >
  `.gotcha.json` > default).
- The cache removes the files that no run used for 7 days, and keeps at most 10 GB.
  A very large project can need several gigabytes. With too little space, each run
  must analyze packages again.
- Disable caching with `--cache=false`, `--cache-dir=off`, `GOTCHA_CACHE=off`,
  or `"cache": false`.
- Limit concurrent package analysis with `--jobs` (`-j`) or `jobs` in
  `.gotcha.json` (defaults to `GOMAXPROCS`).

On a computer with little memory, `GOGC=100` or `GOMEMLIMIT` (for example
`GOMEMLIMIT=1500MiB`) reduces the peak memory of a large project by about 20 to
35 %, and the run takes a few percent longer.

## Output formats and web UI

Select an output format with `--format` (`-f`) and write to a file with `--out`
(`-o`). The file `-` is standard output:

| Format | Description |
| --- | --- |
| `auto` | Default: `pretty` on a terminal, `text` when piped or written to a file |
| `pretty` | Human-readable source snippets, evidence traces, and fix hints |
| `text` | Compiler-style `file:line:col` diagnostics with impact, evidence, and fix hints for editors, scripts, and AI agents |
| `json` | Structured findings and summary |
| `sarif` | SARIF 2.1.0 for GitHub Code Scanning and other code hosts (includes suggested fixes) |

Control terminal colors with `--color=auto|always|never` (`auto` respects
`NO_COLOR`).

### Web UI

Browse findings and per-struct lock matrices in a local browser UI (listens on
`127.0.0.1:8080`, configurable with `--port`; falls back to a free port if in
use):

```sh
gotcha --serve ./...
```

You can also export a report to JSON and inspect it later without re-running
analysis:

```sh
gotcha --export-ui-data=report.json ./...
gotcha --serve --from-json=report.json
```

## Exit status

| Code | Meaning |
| --- | --- |
| `0` | No new findings |
| `1` | One or more findings reported |
| `2` | Invalid configuration or one or more packages could not be analyzed |
| `130` | Interrupted (`Ctrl+C`) |

If some packages fail to compile, `gotcha` still reports findings from the
remaining packages and exits with `2`. It does the same after an internal error
in one package, or if the analysis of one package needs too much work, and
prints the error. A finding in a package that imports this package is then
`likely` at most, because gotcha does not know what the imported code does.
(`--fix` and `--write-baseline` require an analysis of
all packages.)

The JSON output, the exported UI data, and the SARIF output then also name the
missing packages. A complete report does not have these fields:

- JSON has the list `missingPackages`. Each entry has the `package` and the
  `error`. The error can come from a dependency of the package.
- SARIF has `invocations`, with `executionSuccessful` set to `false` and one
  entry in `toolExecutionNotifications` for each package.

## License

`gotcha` is licensed under the [Apache License 2.0](LICENSE).
