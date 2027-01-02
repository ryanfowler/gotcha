// Package cli implements the gotcha command-line interface.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"time"

	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/tty"
	"github.com/ryanfowler/gotcha/internal/ui"
)

// Exit statuses returned by Run.
const (
	ExitClean       = 0
	ExitFindings    = 1
	ExitError       = 2
	ExitInterrupted = 130 // that of a shell for a command that SIGINT ends
)

// Run executes gotcha and returns the exit status. The analysis and the
// server of --serve stop when ctx is done.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return RunInDir(ctx, "", args, stdout, stderr)
}

// RunInDir executes gotcha as if dir were the working directory. An empty dir
// uses the process working directory.
func RunInDir(ctx context.Context, dir string, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "explain":
			return explain(args[1:], stdout, stderr)
		case "version":
			fmt.Fprintln(stdout, "gotcha", version())
			return ExitClean
		case "help":
			return check(ctx, dir, []string{"-h"}, stdout, stderr)
		}
	}
	return check(ctx, dir, args, stdout, stderr)
}

func resolvePath(dir, p string) string {
	if dir == "" || p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

// version returns the version of the module that the binary was built
// from.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

// parse parses the flags of a command. It returns the operands
// and true, or the exit status and false. For the flag -h, it writes
// the text of help to stdout. For a wrong flag, it writes only the error:
// the help text would hide it.
func parse(fs *flag.FlagSet, args []string, help func(io.Writer, *flag.FlagSet, tty.Painter), stdout, stderr io.Writer) (operands []string, status int, ok bool) {
	operands, err := parseFlags(fs, args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		help(stdout, fs, tty.Colors(tty.ColorAuto, stdout))
		return nil, ExitClean, false
	case err != nil:
		newConsole(stderr, tty.ColorAuto).errorf("%v; run \"%s -h\" to see the flags", err, fs.Name())
		return nil, ExitError, false
	}
	return operands, 0, true
}

// check implements the root "gotcha" command, including "--serve".
func check(ctx context.Context, workDir string, args []string, stdout, stderr io.Writer) int {
	var opts options
	opts.dir = workDir
	var output outputOptions
	fs := flag.NewFlagSet("gotcha", flag.ContinueOnError)
	opts.register(fs)
	fs.StringVar(&output.format, "format", "auto", "output `format`: auto, pretty, text, json, or sarif")
	out := fs.String("out", "", "write output to `file` instead of stdout (\"-\" for stdout)")
	fs.StringVar(&output.baseline, "baseline", "", "ignore findings listed in baseline `file`")
	writeBaseline := fs.String("write-baseline", "", "save current findings to baseline `file`")
	uiData := fs.String("export-ui-data", "", "export findings and lock matrices to JSON `file`")
	changedFilesFlag := fs.String("changed-files", "", "report only findings touching these comma-separated `paths`")
	diffBase := fs.String("diff-base", "", "report only findings touching files changed since git `rev`")
	fs.StringVar(&output.confidence, "confidence", report.ConfidenceLikely, "minimum confidence `level` to report: unsupported, likely, or proven")
	fix := fs.Bool("fix", false, "apply suggested fixes to source files")
	serveMode := fs.Bool("serve", false, "start a local web UI to browse findings and lock matrices")
	port := fs.Int("port", ui.DefaultPort, "port on 127.0.0.1 for --serve (falls back to a free port if in use)")
	fromJSON := fs.String("from-json", "", "serve a saved --export-ui-data JSON `file` without running analysis")
	patterns, status, ok := parse(fs, args, writeHelp, stdout, stderr)
	if !ok {
		return status
	}
	con := newConsole(stderr, opts.color)
	fail := func(err error) int { return con.fail(err) } // con can change below
	set := visitedFlags(fs)
	if set["explain"] && opts.explain == "" {
		return fail(errors.New("--explain expects file:line"))
	}
	if set["explain-race"] && opts.explainRace == "" {
		return fail(errors.New("--explain-race expects file:line"))
	}
	noPatterns := len(patterns) == 0
	if len(patterns) == 0 {
		patterns = []string{"."}
	}
	if *out == "-" {
		*out = ""
	}
	if *writeBaseline == "-" || *uiData == "-" {
		return fail(errors.New("--write-baseline and --export-ui-data expect a file: standard output has the report"))
	}
	if *serveMode {
		if opts.explain != "" {
			return fail(fmt.Errorf("--explain cannot be combined with --serve"))
		}
		if opts.explainRace != "" {
			return fail(fmt.Errorf("--explain-race cannot be combined with --serve"))
		}
		for _, name := range []string{"format", "out", "baseline", "write-baseline", "export-ui-data", "changed-files", "diff-base", "confidence", "fix"} {
			if set[name] {
				return fail(fmt.Errorf("--%s cannot be combined with --serve", name))
			}
		}
		if *fromJSON != "" {
			// No analysis runs, so these arguments would have no effect.
			for _, name := range slices.Sorted(maps.Keys(set)) {
				if !slices.Contains([]string{"serve", "from-json", "port", "color"}, name) {
					return fail(fmt.Errorf("--%s cannot be combined with --from-json, which runs no analysis", name))
				}
			}
			if !noPatterns {
				return fail(fmt.Errorf("the package %s cannot be combined with --from-json, which runs no analysis", patterns[0]))
			}
		}
		return serve(ctx, &opts, set, *port, resolvePath(workDir, *fromJSON), patterns, stdout, con)
	}
	if set["port"] {
		return fail(fmt.Errorf("--port can only be used with --serve"))
	}
	if set["from-json"] {
		return fail(fmt.Errorf("--from-json can only be used with --serve"))
	}
	opts.cacheExplicit = set["cache"]
	lc, err := loadConfig(workDir, opts.configPath, set["config"])
	if err != nil {
		return fail(err)
	}
	if err := lc.apply(&opts, &output, set); err != nil {
		return fail(err)
	}
	con = newConsole(stderr, opts.color) // the config file can set the colors
	if err := checkChoice("format", output.format, formats); err != nil {
		return fail(err)
	}
	if err := checkChoice("confidence", output.confidence, confidences); err != nil {
		return fail(err)
	}
	opts.unsupported = output.confidence == report.ConfidenceUnsupported
	// A person reads a terminal. A program reads a pipe or a file.
	toTerminal := *out == "" && tty.IsTerminal(stdout)
	if output.format == "auto" {
		output.format = "text"
		if toTerminal {
			output.format = "pretty"
		}
	}
	if *fix && *writeBaseline != "" {
		return fail(fmt.Errorf("--fix cannot be combined with --write-baseline"))
	}
	// Find the errors in the flags, baseline, and diff selection first:
	// an error there must not cost an analysis.
	selection, err := opts.suite()
	if err != nil {
		return fail(lc.wrapErr(err))
	}
	var baseline *report.Baseline
	// When writing a new baseline without an explicit --baseline flag,
	// do not fail if a config-specified baseline file does not exist yet.
	if output.baseline != "" && (*writeBaseline == "" || set["baseline"]) {
		var err error
		if baseline, err = report.LoadBaseline(resolvePath(workDir, output.baseline)); err != nil {
			return fail(lc.wrapErr(err))
		}
	}
	changedSet, err := loadChangedFiles(workDir, *changedFilesFlag, set["changed-files"], *diffBase, set["diff-base"], con.warnf)
	if err != nil {
		return fail(err)
	}

	start := time.Now()
	all, broken, err := opts.analyze(ctx, selection, patterns, con)
	if opts.trace != nil && err == nil {
		fmt.Fprintln(stderr, tty.PrintableLines(opts.trace.String()))
	}
	if err != nil {
		return fail(err)
	}
	// A baseline must not miss the findings of a package, and a fix must not
	// change code that does not compile.
	if broken != nil && (all == nil || *writeBaseline != "" || *fix) {
		return fail(broken)
	}
	colorOn := opts.color == tty.ColorAlways || toTerminal && bool(tty.Colors(opts.color, stdout))
	pretty := report.PrettyOptions{
		// A file gets colors only if the user demands them.
		Color:           colorOn,
		Hyperlinks:      toTerminal && colorOn,
		Packages:        all.Packages,
		Elapsed:         time.Since(start),
		Unsupported:     all.Unsupported,
		HarmlessInTests: all.HarmlessInTests,
	}
	findings := all.Findings
	if baseline != nil {
		findings = baseline.Filter(findings)
		pretty.Accepted = hiddenBy(all.Findings, findings)
	}
	if changedSet != nil {
		shown := filterChangedFiles(findings, changedSet)
		pretty.Filtered = hiddenBy(findings, shown)
		findings = shown
	}
	findings = report.Group(findings)
	if output.confidence == report.ConfidenceProven {
		shown := slices.DeleteFunc(slices.Clone(findings), func(f report.Finding) bool { return f.Confidence != report.ConfidenceProven })
		pretty.Unsure = hiddenBy(findings, shown)
		findings = shown
	}
	findings = visible(findings)
	if *fix {
		fixed, err := report.ApplyFixes(dropOtherFixes(findings, changedSet))
		if err != nil {
			return fail(err)
		}
		findings = fixed.Remaining
		for _, reason := range fixed.Skipped {
			con.warnf("skipped a fix: %s", reason)
		}
		if fixed.Applied > 0 {
			con.infof("applied %s in %s", report.Plural(fixed.Applied, "fix"), report.Plural(fixed.Files, "file"))
			// The positions and fix offsets of the other findings can be wrong now.
			pretty.NoSource = true
			for i := range findings {
				findings[i].Fixes = nil
			}
		}
	}
	rep := all.With(findings, all.LockMatrices)
	// The UI data shows the state before a new baseline accepts it.
	if *uiData != "" {
		if err := writeFile(resolvePath(workDir, *uiData), rep.WriteJSON); err != nil {
			return fail(err)
		}
	}
	if *writeBaseline != "" {
		// The new baseline is a snapshot of all the current findings,
		// also of those that the old baseline accepts.
		if err := report.NewBaseline(all.Findings, all.Root).Save(resolvePath(workDir, *writeBaseline)); err != nil {
			return fail(err)
		}
		con.infof("wrote %s to the baseline %s", report.Plural(len(all.Findings), "finding"), *writeBaseline)
		findings = nil // all of them are accepted now
		pretty.Accepted, pretty.Filtered, pretty.Unsure = hiddenBy(all.Findings, nil), 0, 0
		rep = all.With(nil, nil)
	}

	var write func(io.Writer) error
	// As a compiler does, name the files from the working directory.
	dir := workDir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	switch output.format {
	case "pretty":
		pretty.Dir = dir
		if toTerminal {
			pretty.Width = tty.Width(stdout)
		}
		write = func(w io.Writer) error { return rep.WritePretty(w, pretty) }
	case "text":
		write = func(w io.Writer) error {
			return rep.WriteText(w, report.TextOptions{
				Dir:             dir,
				NoSource:        pretty.NoSource,
				Accepted:        pretty.Accepted,
				Filtered:        pretty.Filtered,
				Unsure:          pretty.Unsure,
				Unsupported:     pretty.Unsupported,
				HarmlessInTests: pretty.HarmlessInTests,
			})
		}
	case "json":
		// The matrices are large and belong to the UI data.
		write = all.With(findings, nil).WriteJSON
	case "sarif":
		write = func(w io.Writer) error { return rep.WriteSARIF(w, version(), repositoryRoot(all.Root)) }
	}
	if *out == "" {
		err = write(stdout)
	} else {
		err = writeFile(resolvePath(workDir, *out), write)
	}
	if err != nil {
		return fail(err)
	}
	if broken != nil {
		return fail(fmt.Errorf("the report is not complete: %w", broken))
	}
	if len(findings) > 0 {
		return ExitFindings
	}
	return ExitClean
}

// visible returns the findings that the user sees if no other step hides one of them.
func visible(findings []report.Finding) []report.Finding {
	return report.OneAtPlace(report.Group(findings))
}

// hiddenBy returns how many more findings the user would see without a step that leaves only the findings after of the findings before.
func hiddenBy(before, after []report.Finding) int {
	return len(visible(before)) - len(visible(after))
}

// writeFile creates a file and fills it with write.
func writeFile(path string, write func(io.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// untilInterrupt returns a context that ends with ctx or at the first interrupt
// signal. After the first interrupt, the default applies again, so that a second
// one ends the process immediately. The caller must call stop.
func untilInterrupt(ctx context.Context) (_ context.Context, stop context.CancelFunc) {
	ctx, stop = signal.NotifyContext(ctx, os.Interrupt)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}
