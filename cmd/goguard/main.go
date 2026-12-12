// Command goguard is a static analyzer for Go. It finds struct fields
// that are used without the mutex that guards them, and unsafe code
// that breaks the rules of the garbage collector, of memory layout, and
// of cgo.
//
// Usage:
//
//	goguard check [flags] [packages]
//	goguard version
//
// The exit status of check is 0 if there are no new findings, 1 if
// there are findings, and 2 if the configuration is wrong or the
// packages do not load.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/ryanfowler/goguard/internal/report"
)

// Exit statuses.
const (
	exitClean    = 0
	exitFindings = 1
	exitError    = 2
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `goguard finds lock and unsafe-pointer defects in Go code.

Usage:

	goguard check [flags] [packages]    analyze packages and report findings
	goguard version                     print the version

The package patterns are those of the go command; the default is ".".
Run "goguard check -h" for the flags.
`

// run executes one goguard command and returns the exit status.
func run(_ context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	switch args[0] {
	case "check":
		return check(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, "goguard", version())
		return exitClean
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return exitClean
	}
	fmt.Fprintf(stderr, "goguard: unknown command %q\n\n%s", args[0], usage)
	return exitError
}

// version returns the version of the module that the binary was built
// from.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

// parse parses the flags of a subcommand. It returns the package
// patterns and true, or the exit status and false.
func parse(fs *flag.FlagSet, args []string, stderr io.Writer) (patterns []string, status int, ok bool) {
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s [flags] [packages]\n\nFlags:\n", fs.Name())
		fs.PrintDefaults()
	}
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return nil, exitClean, false
	case err != nil:
		return nil, exitError, false
	}
	patterns = fs.Args()
	if len(patterns) == 0 {
		patterns = []string{"."}
	}
	return patterns, 0, true
}

// check implements "goguard check".
func check(args []string, stdout, stderr io.Writer) int {
	var opts options
	fs := flag.NewFlagSet("goguard check", flag.ContinueOnError)
	opts.register(fs)
	format := fs.String("format", "text", "output format: text, json, or sarif")
	out := fs.String("out", "", "write the output to this file; the default is standard output")
	baselinePath := fs.String("baseline", "", "do not report the findings that this baseline file accepts")
	writeBaseline := fs.String("write-baseline", "", "write the current findings to this baseline file")
	uiData := fs.String("export-ui-data", "", "write the findings and the lock matrices to this JSON file")
	patterns, status, ok := parse(fs, args, stderr)
	if !ok {
		return status
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "goguard: %v\n", err)
		return exitError
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		return fail(fmt.Errorf("unknown format %q; use text, json, or sarif", *format))
	}
	// Find the errors in the flags and in the baseline first: an error
	// there must not cost an analysis.
	selection, err := opts.suite()
	if err != nil {
		return fail(err)
	}
	var baseline *report.Baseline
	if *baselinePath != "" {
		var err error
		if baseline, err = report.LoadBaseline(*baselinePath); err != nil {
			return fail(err)
		}
	}

	pkgs, broken, err := load(&opts, patterns)
	if err = errors.Join(err, broken); err != nil {
		return fail(err)
	}
	all, err := analyze(selection, pkgs)
	if err != nil {
		return fail(err)
	}
	findings := all.Findings
	if baseline != nil {
		findings = baseline.Filter(findings)
	}
	rep := report.NewReport(findings, all.LockMatrices, all.Root)
	// The UI data shows the state before a new baseline accepts it.
	if *uiData != "" {
		if err := writeFile(*uiData, rep.WriteJSON); err != nil {
			return fail(err)
		}
	}
	if *writeBaseline != "" {
		// The new baseline is a snapshot of all the current findings,
		// also of those that the old baseline accepts.
		if err := report.NewBaseline(all.Findings, all.Root).Save(*writeBaseline); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stderr, "goguard: wrote %d findings to the baseline %s\n", len(all.Findings), *writeBaseline)
		findings = nil // all of them are accepted now
		rep = report.NewReport(nil, nil, all.Root)
	}

	var write func(io.Writer) error
	switch *format {
	case "text":
		// As a compiler does, name the files from the working directory.
		dir, _ := os.Getwd()
		write = func(w io.Writer) error { return rep.WriteText(w, dir) }
	case "json":
		// The matrices are large and belong to the UI data.
		write = report.NewReport(findings, nil, all.Root).WriteJSON
	case "sarif":
		write = func(w io.Writer) error { return rep.WriteSARIF(w, version(), repositoryRoot(all.Root)) }
	}
	if *out == "" {
		err = write(stdout)
	} else {
		err = writeFile(*out, write)
	}
	if err != nil {
		return fail(err)
	}
	if len(findings) > 0 {
		return exitFindings
	}
	return exitClean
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
