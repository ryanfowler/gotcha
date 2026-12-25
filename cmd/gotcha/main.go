// Command gotcha is a static analyzer for Go. It finds struct fields
// that are used without the mutex that guards them, data races between
// goroutines that use no mutex at all, and unsafe code that breaks the
// rules of the garbage collector, of memory layout, and of cgo. It also
// finds leaks of goroutines and resources, mistakes in the use of common
// packages, and security vulnerabilities.
//
// Usage:
//
//	gotcha [flags] [packages]
//	gotcha -serve [flags] [packages]
//	gotcha explain [flags] [rule]
//	gotcha version
//
// The exit status is 0 if there are no new findings, 1 if there are
// findings, 2 if the configuration is wrong or the packages do not load,
// and 130 if an interrupt stops the analysis.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/tty"
	"github.com/ryanfowler/gotcha/internal/ui"
)

// Exit statuses.
const (
	exitClean       = 0
	exitFindings    = 1
	exitError       = 2
	exitInterrupted = 130 // that of a shell for a command that SIGINT ends
)

// gcPercent is the default garbage collection target. The analysis allocates
// much memory for a short time. With the default of Go, the collection takes
// about 20% more CPU time, and saves only about 25% of the memory.
const gcPercent = 200

func main() {
	if _, set := os.LookupEnv("GOGC"); !set {
		debug.SetGCPercent(gcPercent)
	}
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run executes gotcha and returns the exit status. The analysis and the
// server of -serve stop when ctx is done.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "explain":
			return explain(args[1:], stdout, stderr)
		case "version":
			fmt.Fprintln(stdout, "gotcha", version())
			return exitClean
		case "help":
			return check(ctx, []string{"-h"}, stdout, stderr)
		}
	}
	return check(ctx, args, stdout, stderr)
}

// version returns the version of the module that the binary was built
// from.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(devel)"
}

// parse parses the flags of a command. It returns the other arguments
// and true, or the exit status and false. For the flag -h, it writes
// the text of help to stdout. For a wrong flag, it writes only the error:
// the help text would hide it.
func parse(fs *flag.FlagSet, args []string, help func(io.Writer, *flag.FlagSet, tty.Painter), stdout, stderr io.Writer) (rest []string, status int, ok bool) {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		help(stdout, fs, tty.Colors(tty.ColorAuto, stdout))
		return nil, exitClean, false
	case err != nil:
		newConsole(stderr, tty.ColorAuto).errorf("%v; run \"%s -h\" to see the flags", err, fs.Name())
		return nil, exitError, false
	}
	return fs.Args(), 0, true
}

// check implements the root "gotcha" command, including "-serve".
func check(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var opts options
	var output outputOptions
	fs := flag.NewFlagSet("gotcha", flag.ContinueOnError)
	opts.register(fs)
	fs.StringVar(&output.format, "format", "auto", "output format: auto, pretty, text, json, or sarif; auto is pretty on a terminal and text otherwise")
	out := fs.String("out", "", "write the output to this file; the default is standard output")
	fs.StringVar(&output.baseline, "baseline", "", "do not report the findings that this baseline file accepts")
	writeBaseline := fs.String("write-baseline", "", "write the current findings to this baseline file")
	uiData := fs.String("export-ui-data", "", "write the findings and the lock matrices to this JSON file")
	changedFilesFlag := fs.String("changed-files", "", "comma-separated file paths; report only findings that are in these files or have an evidence step there")
	diffBase := fs.String("diff-base", "", "git revision; report only findings that are in a file changed relative to this revision, or have an evidence step there")
	fs.StringVar(&output.confidence, "confidence", report.ConfidenceLikely, "smallest confidence of the reported findings: unsupported, likely, or proven; proven omits the findings that depend on an assumption, and unsupported adds those for which the program gives no evidence")
	fix := fs.Bool("fix", false, "apply suggested fixes to source files")
	serveMode := fs.Bool("serve", false, "start the web UI server to browse findings and lock matrices in a browser")
	port := fs.Int("port", ui.DefaultPort, "port on 127.0.0.1 for -serve; if the port is in use, gotcha takes a free one")
	fromJSON := fs.String("from-json", "", "show the report in this file, which -export-ui-data wrote, with -serve; no analysis runs")
	patterns, status, ok := parse(fs, args, writeHelp, stdout, stderr)
	if !ok {
		return status
	}
	con := newConsole(stderr, opts.color)
	fail := func(err error) int { return con.fail(err) } // con can change below
	set := visitedFlags(fs)
	if set["explain"] && opts.explain == "" {
		return fail(errors.New("-explain expects file:line"))
	}
	if set["explain-race"] && opts.explainRace == "" {
		return fail(errors.New("-explain-race expects file:line"))
	}
	noPatterns := len(patterns) == 0
	if len(patterns) == 0 {
		patterns = []string{"."}
	}
	if *serveMode {
		if opts.explain != "" {
			return fail(fmt.Errorf("-explain cannot be combined with -serve"))
		}
		if opts.explainRace != "" {
			return fail(fmt.Errorf("-explain-race cannot be combined with -serve"))
		}
		for _, name := range []string{"format", "out", "baseline", "write-baseline", "export-ui-data", "changed-files", "diff-base", "confidence", "fix"} {
			if set[name] {
				return fail(fmt.Errorf("-%s cannot be combined with -serve", name))
			}
		}
		if *fromJSON != "" {
			// No analysis runs, so these arguments would have no effect.
			for _, name := range slices.Sorted(maps.Keys(set)) {
				if !slices.Contains([]string{"serve", "from-json", "port", "color"}, name) {
					return fail(fmt.Errorf("-%s cannot be combined with -from-json, which runs no analysis", name))
				}
			}
			if !noPatterns {
				return fail(fmt.Errorf("the package %s cannot be combined with -from-json, which runs no analysis", patterns[0]))
			}
		}
		return serve(ctx, &opts, set, *port, *fromJSON, patterns, stdout, con)
	}
	if set["port"] {
		return fail(fmt.Errorf("-port can only be used with -serve"))
	}
	if set["from-json"] {
		return fail(fmt.Errorf("-from-json can only be used with -serve"))
	}
	opts.cacheExplicit = set["cache"]
	lc, err := loadConfig(opts.configPath, set["config"])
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
		return fail(fmt.Errorf("-fix cannot be combined with -write-baseline"))
	}
	// Find the errors in the flags, baseline, and diff selection first:
	// an error there must not cost an analysis.
	selection, err := opts.suite()
	if err != nil {
		return fail(lc.wrapErr(err))
	}
	var baseline *report.Baseline
	// When writing a new baseline without an explicit -baseline flag,
	// do not fail if a config-specified baseline file does not exist yet.
	if output.baseline != "" && (*writeBaseline == "" || set["baseline"]) {
		var err error
		if baseline, err = report.LoadBaseline(output.baseline); err != nil {
			return fail(lc.wrapErr(err))
		}
	}
	changedSet, err := loadChangedFiles(*changedFilesFlag, set["changed-files"], *diffBase, set["diff-base"], con.warnf)
	if err != nil {
		return fail(err)
	}

	start := time.Now()
	all, broken, err := opts.analyze(ctx, selection, patterns, con)
	if opts.trace != nil && err == nil {
		fmt.Fprintln(stderr, opts.trace)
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
		Color:       colorOn,
		Hyperlinks:  toTerminal && colorOn,
		Packages:    all.Packages,
		Elapsed:     time.Since(start),
		Unsupported: all.Unsupported,
	}
	findings := all.Findings
	if baseline != nil {
		findings = baseline.Filter(findings)
		pretty.Accepted = len(all.Findings) - len(findings)
	}
	if output.confidence == report.ConfidenceProven {
		shown := slices.DeleteFunc(slices.Clone(findings), func(f report.Finding) bool { return f.Confidence != report.ConfidenceProven })
		pretty.Unsure = len(findings) - len(shown)
		findings = shown
	}
	if changedSet != nil {
		shown := filterChangedFiles(findings, changedSet)
		pretty.Filtered = len(findings) - len(shown)
		findings = shown
	}
	if *fix {
		var applied, files int
		findings, applied, files, err = report.ApplyFixes(dropOtherFixes(findings, changedSet))
		if err != nil {
			return fail(err)
		}
		if applied > 0 {
			con.infof("applied %s in %s", plural(applied, "fix"), plural(files, "file"))
			// The positions of the other findings can be wrong now.
			pretty.NoSource = true
		}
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
		con.infof("wrote %s to the baseline %s", plural(len(all.Findings), "finding"), *writeBaseline)
		findings = nil // all of them are accepted now
		pretty.Accepted, pretty.Filtered, pretty.Unsure = len(all.Findings), 0, 0
		rep = report.NewReport(nil, nil, all.Root)
	}

	var write func(io.Writer) error
	// As a compiler does, name the files from the working directory.
	dir, _ := os.Getwd()
	switch output.format {
	case "pretty":
		pretty.Dir = dir
		if toTerminal {
			pretty.Width = tty.Width(stdout)
		}
		write = func(w io.Writer) error { return rep.WritePretty(w, pretty) }
	case "text":
		write = func(w io.Writer) error { return rep.WriteText(w, dir) }
	case "json":
		// The matrices are large and belong to the UI data.
		write = report.NewReport(findings, nil, all.Root).WriteJSON
	case "sarif":
		if pretty.NoSource {
			// The offsets of the other fixes can be wrong also.
			for i := range rep.Findings {
				rep.Findings[i].Fixes = nil
			}
		}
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
	if broken != nil {
		return fail(fmt.Errorf("the report is not complete: %w", broken))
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

// untilInterrupt returns a context that ends with ctx or at the first interrupt
// signal. After the first interrupt, the default applies again, so that a second
// one ends the process immediately. The caller must call stop.
func untilInterrupt(ctx context.Context) (_ context.Context, stop context.CancelFunc) {
	ctx, stop = signal.NotifyContext(ctx, os.Interrupt)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

// serve implements "gotcha -serve". It runs until ctx is done or the
// user interrupts it.
func serve(ctx context.Context, opts *options, set map[string]bool, port int, fromJSON string, patterns []string, stdout io.Writer, con *console) int {
	fail := func(err error) int { return con.fail(err) } // con can change below
	var rep *report.Report
	if fromJSON != "" {
		var err error
		if rep, err = ui.LoadReport(fromJSON); err != nil {
			return fail(err)
		}
	} else {
		opts.cacheExplicit = set["cache"]
		lc, err := loadConfig(opts.configPath, set["config"])
		if err != nil {
			return fail(err)
		}
		if err := lc.apply(opts, nil, set); err != nil {
			return fail(err)
		}
		con = newConsole(con.w, opts.color) // the config file can set the colors
		selection, err := opts.suite()
		if err != nil {
			return fail(lc.wrapErr(err))
		}
		// The UI is for exploration: it shows the packages that
		// compile, and names the others.
		var broken error
		rep, broken, err = opts.analyze(ctx, selection, patterns, con)
		if err != nil {
			return fail(err)
		}
		if rep == nil {
			return fail(broken)
		}
		if broken != nil {
			con.warnf("the UI does not show the packages with errors.\n%v", broken)
		}
	}
	server, err := ui.NewServer(rep)
	if err != nil {
		return fail(err)
	}
	ln, err := ui.Listen(port)
	if err != nil {
		return fail(err)
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok && tcp.Port != port && port != 0 {
		con.warnf("port %d is in use; the server uses port %d", port, tcp.Port)
	}
	paint := tty.Colors(opts.color, stdout)
	fmt.Fprintf(stdout, "%s %s, %d lock matrices; source root %s\n",
		paint.Paint(tty.Green, "gotcha:"), plural(rep.Summary.Total, "finding"), rep.Summary.Structs, rep.Root)
	fmt.Fprintf(stdout, "%s open %s %s\n", paint.Paint(tty.Green, "gotcha:"),
		paint.Paint(tty.Underline, "http://"+ln.Addr().String()), paint.Paint(tty.Dim, "(Ctrl+C to stop)"))

	ctx, stop := untilInterrupt(ctx)
	defer stop()
	if err := server.Serve(ctx, ln); err != nil {
		return fail(err)
	}
	return exitClean
}

// explain implements "gotcha explain". With a rule, it describes the
// rule and how to select and ignore it. Without a rule, it lists all
// the rules.
func explain(args []string, stdout, stderr io.Writer) int {
	var color string
	fs := flag.NewFlagSet("gotcha explain", flag.ContinueOnError)
	registerColor(fs, &color)
	args, status, ok := parse(fs, args, writeExplainHelp, stdout, stderr)
	if !ok {
		return status
	}
	paint := tty.Colors(color, stdout)
	severity := func(s string) string {
		if s == report.SeverityError {
			return paint.Paint(tty.Red, s)
		}
		return paint.Paint(tty.Yellow, s)
	}
	width := 80
	if n := tty.Width(stdout); n > 0 {
		width = min(max(n, 40), 100)
	}
	if len(args) == 0 {
		nameW := 0
		for _, rule := range report.Rules {
			nameW = max(nameW, len(rule.ID))
		}
		sevW := len(report.SeverityWarning)
		prefixW := 2 + nameW + 2 + sevW + 2
		contIndent := strings.Repeat(" ", prefixW)
		wrapTTY := tty.IsTerminal(stdout)
		descW := max(width-prefixW, 24)
		for i, mod := range report.Modules {
			if i > 0 {
				fmt.Fprintln(stdout)
			}
			fmt.Fprintf(stdout, "%s\n", paint.Paint(tty.Bold, strings.ToUpper(mod[:1])+mod[1:]+":"))
			for _, rule := range report.RulesOf(mod) {
				mark := map[report.Selection]string{report.OnRequest: "(opt-in)", report.IfSupported: "(if supported)"}[rule.Selection]
				summary := strings.TrimSpace(rule.Summary + " " + mark)
				lines := []string{summary}
				if wrapTTY {
					lines = tty.Wrap(summary, descW)
				}
				for j, line := range lines {
					if text, ok := strings.CutSuffix(line, mark); ok && mark != "" && j == len(lines)-1 {
						line = text + paint.Paint(tty.Dim, mark)
					}
					if j == 0 {
						fmt.Fprintf(stdout, "  %s%s  %s%s  %s\n",
							paint.Paint(tty.Cyan, rule.ID), strings.Repeat(" ", nameW-len(rule.ID)),
							severity(rule.Severity), strings.Repeat(" ", sevW-len(rule.Severity)), line)
					} else {
						fmt.Fprintf(stdout, "%s%s\n", contIndent, line)
					}
				}
			}
		}
		footer := `Run "gotcha explain <rule>" to see details, or "-enable=<module>,<rule>" for opt-in rules. "-enable=all" runs every rule.`
		fmt.Fprintln(stdout)
		if wrapTTY {
			for _, line := range tty.Wrap(footer, width) {
				fmt.Fprintln(stdout, paint.Paint(tty.Dim, line))
			}
		} else {
			fmt.Fprintln(stdout, paint.Paint(tty.Dim, footer))
		}
		return exitClean
	}
	rule, ok := report.LookupRule(args[0])
	if !ok || len(args) > 1 {
		newConsole(stderr, color).errorf("unknown rule %q; run \"gotcha explain\" to see the rules", strings.Join(args, " "))
		return exitError
	}
	paragraph := func(text string) {
		for _, line := range tty.Wrap(text, width-2) {
			fmt.Fprintf(stdout, "  %s\n", line)
		}
	}
	fmt.Fprintf(stdout, "%s %s\n", paint.Paint(tty.Bold, rule.ID), paint.Paint(tty.Dim, "· "+rule.Module+" module · ")+severity(rule.Severity))
	paragraph(rule.Summary + ".")
	fmt.Fprintf(stdout, "\n%s\n", paint.Paint(tty.Bold, "What to do:"))
	paragraph(rule.Help())
	impact := rule.Impact()
	fmt.Fprintf(stdout, "\n%s\n", paint.Paint(tty.Bold, "Impact:"))
	paragraph("Consequence: " + impact.Consequence + ". A finding can have a different one.")
	paragraph("Trigger: " + impact.Trigger)
	if len(impact.Assumptions) > 0 {
		paragraph("Assumes: " + strings.Join(impact.Assumptions, " "))
	}
	fmt.Fprintf(stdout, "\n%s\n", paint.Paint(tty.Bold, "How to select it:"))
	switch rule.Selection {
	case report.OnRequest:
		paragraph("This rule can report correct code, so it runs only on request.")
		fmt.Fprintf(stdout, "  Run it:       gotcha -enable=%s,%s ./...\n", rule.Module, rule.ID)
	case report.IfSupported:
		paragraph(fmt.Sprintf("This rule runs by default with the %s module. It then reports only the findings for which the program shows two separate runs, such as a request and a goroutine. If you name the rule, it reports all its findings, and some of them can be in correct code.", rule.Module))
		fmt.Fprintf(stdout, "  Report all:   gotcha -enable=%s,%s ./...\n", rule.Module, rule.ID)
		fmt.Fprintf(stdout, "  Turn it off:  gotcha -disable=%s ./...\n", rule.ID)
	default:
		paragraph(fmt.Sprintf("This rule runs by default with the %s module.", rule.Module))
		fmt.Fprintf(stdout, "  Turn it off:  gotcha -disable=%s ./...\n", rule.ID)
	}
	fmt.Fprintf(stdout, "\n%s\n", paint.Paint(tty.Bold, "How to ignore one finding:"))
	paragraph("Put this comment at the end of the line of the finding, or on the line before it.")
	fmt.Fprintf(stdout, "  //gotcha:ignore %s <reason>\n", rule.ID)
	return exitClean
}
