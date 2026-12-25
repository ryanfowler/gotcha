package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ryanfowler/gotcha/internal/tty"
)

// console writes the messages of gotcha to standard error. Each message
// starts with "gotcha:". On a terminal, the color of that label shows
// the kind of the message.
type console struct {
	w     io.Writer
	paint tty.Painter
}

// newConsole returns a console for w. The mode is the value of the
// -color flag.
func newConsole(w io.Writer, mode string) *console {
	return &console{w: w, paint: tty.Colors(mode, w)}
}

// errorf reports why the command cannot continue.
func (c *console) errorf(format string, args ...any) {
	c.say(tty.Red, "gotcha:", format, args...)
}

// fail reports the error that stops the command, and returns the exit status.
func (c *console) fail(err error) int {
	c.errorf("%v", err)
	if errors.Is(err, errInterrupted) {
		return exitInterrupted
	}
	return exitError
}

// warnf reports a problem that does not stop the command.
func (c *console) warnf(format string, args ...any) {
	c.say(tty.Yellow, "gotcha: warning:", format, args...)
}

// infof reports something that the command did.
func (c *console) infof(format string, args ...any) {
	c.say(tty.Green, "gotcha:", format, args...)
}

func (c *console) say(style tty.Style, label, format string, args ...any) {
	fmt.Fprintf(c.w, "%s %s\n", c.paint.Paint(style, label), fmt.Sprintf(format, args...))
}

// plural returns a count and a noun, such as "1 package", "3 packages",
// or "2 fixes".
func plural(n int, noun string) string {
	switch {
	case n == 1:
		return "1 " + noun
	case strings.HasSuffix(noun, "x"):
		return fmt.Sprintf("%d %ses", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// writeHelp writes the usage, examples, and grouped flags of gotcha,
// wrapped to the width of the terminal w.
func writeHelp(w io.Writer, fs *flag.FlagSet, paint tty.Painter) {
	heading := func(s string) string { return paint.Paint(tty.Bold, s) }
	row := func(command, text string) string {
		pad := strings.Repeat(" ", max(40-len(command), 1))
		return "  " + paint.Paint(tty.Cyan, command) + pad + text + "\n"
	}
	fmt.Fprint(w, paint.Paint(tty.Bold, "gotcha")+" finds lock, data-race, leak, unsafe-pointer, and security defects in Go code.\n\n"+
		heading("Usage:")+"\n"+
		row("gotcha [flags] [packages]", "analyze packages and report findings")+
		row("gotcha -serve [flags] [packages]", "analyze packages and show the results in a browser")+
		row("gotcha explain [rule]", "describe one rule, or list all rules")+
		row("gotcha version", "print the version")+
		"\n"+heading("Examples:")+"\n"+
		row("gotcha ./...", "check all packages of the module")+
		row("gotcha -enable=races ./internal/...", "run only the races module")+
		row("gotcha -diff-base=main ./...", "report only findings about files changed since main")+
		row("gotcha -format=sarif -out=out.sarif .", "write a SARIF file")+
		row("gotcha -serve ./...", "browse the findings and the lock matrices")+
		"\nThe package patterns are those of the go command; the default is \".\".\n"+
		"Put the flags before the packages.\n")
	writeFlags(w, fs, paint)
}

// writeExplainHelp writes the usage and the flags of "gotcha explain".
func writeExplainHelp(w io.Writer, fs *flag.FlagSet, paint tty.Painter) {
	fmt.Fprintf(w, "%s describes one rule: what it finds, what to do, and how to select and ignore it.\nWithout a rule, it lists all the rules.\n\n%s\n  %s\n",
		paint.Paint(tty.Bold, "gotcha explain"), paint.Paint(tty.Bold, "Usage:"), paint.Paint(tty.Cyan, "gotcha explain [flags] [rule]"))
	writeFlags(w, fs, paint)
}

// flagGroups orders flags into logical sections for "-h" output.
var flagGroups = []struct {
	title string
	names []string
}{
	{"Rule selection", []string{"enable", "disable", "include-tests", "tags"}},
	{"Output", []string{"format", "out", "color", "fix", "export-ui-data", "explain", "explain-race"}},
	{"Web UI", []string{"serve", "port", "from-json"}},
	{"Filtering & baselines", []string{"baseline", "write-baseline", "diff-base", "changed-files", "confidence"}},
	{"Performance & config", []string{"config", "cache", "cache-dir", "jobs"}},
	{"Lock inference", []string{"min-accesses", "dominance-ratio"}},
}

// writeFlags writes flags grouped by category, wrapped to the width of
// the terminal w.
func writeFlags(w io.Writer, fs *flag.FlagSet, paint tty.Painter) {
	width := 80
	if n := tty.Width(w); n > 0 {
		width = min(max(n, 40), 100)
	}
	const indent = "      "

	byName := make(map[string]*flag.Flag)
	var order []string
	fs.VisitAll(func(f *flag.Flag) {
		byName[f.Name] = f
		order = append(order, f.Name)
	})
	writeOne := func(f *flag.Flag) {
		kind, usage := flag.UnquoteUsage(f)
		fmt.Fprintf(w, "  %s", paint.Paint(tty.Cyan, "-"+f.Name))
		if kind != "" {
			fmt.Fprintf(w, " %s", paint.Paint(tty.Dim, kind))
		}
		// The zero value of a flag is not worth a mention.
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
			fmt.Fprintf(w, " %s", paint.Paint(tty.Dim, "(default "+f.DefValue+")"))
		}
		fmt.Fprintln(w)
		for _, line := range tty.Wrap(usage, width-len(indent)) {
			fmt.Fprintf(w, "%s%s\n", indent, line)
		}
	}

	shown := make(map[string]bool)
	for _, g := range flagGroups {
		var present []*flag.Flag
		for _, name := range g.names {
			if f, ok := byName[name]; ok {
				present = append(present, f)
				shown[name] = true
			}
		}
		if len(present) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", paint.Paint(tty.Bold, g.title+":"))
		for _, f := range present {
			writeOne(f)
		}
	}
	var other []*flag.Flag
	for _, name := range order {
		if !shown[name] {
			other = append(other, byName[name])
		}
	}
	if len(other) > 0 {
		fmt.Fprintf(w, "\n%s\n", paint.Paint(tty.Bold, "Other:"))
		for _, f := range other {
			writeOne(f)
		}
	}
}

// status shows the current stage of a long operation on one terminal
// line, with optional package progress and elapsed time. It is a
// driver.Progress. A nil status shows nothing.
type status struct {
	c     *console
	start time.Time
	quit  chan struct{}
	done  chan struct{}
	once  sync.Once

	mu       sync.Mutex
	stage    string
	pkgDone  atomic.Int64
	pkgTotal atomic.Int64
	pkgDeps  atomic.Bool
	cached   atomic.Int64
}

// startStatus returns a status that writes to the console. If the
// console is not a terminal, it returns nil. The caller must call stop
// before it writes to the console.
func startStatus(c *console) *status {
	if !tty.IsTerminal(c.w) {
		return nil
	}
	s := &status{c: c, start: time.Now(), quit: make(chan struct{}), done: make(chan struct{})}
	go s.loop()
	return s
}

// Stage changes the stage that the status line names and clears package progress.
func (s *status) Stage(stage string) {
	if s == nil {
		return
	}
	s.pkgTotal.Store(0)
	s.mu.Lock()
	s.stage = stage
	s.mu.Unlock()
}

// Packages switches the status line to package progress mode.
// If withDeps is true, the label notes that dependencies are included.
func (s *status) Packages(total int, withDeps bool) {
	if s == nil {
		return
	}
	s.pkgDone.Store(0)
	s.cached.Store(0)
	s.pkgDeps.Store(withDeps)
	s.pkgTotal.Store(int64(total))
	s.mu.Lock()
	s.stage = "analyzing"
	s.mu.Unlock()
}

// Done records one completed package, noting whether it came from cache.
func (s *status) Done(cached bool) {
	if s == nil {
		return
	}
	s.pkgDone.Add(1)
	if cached {
		s.cached.Add(1)
	}
}

// stop removes the status line.
func (s *status) stop() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		close(s.quit)
		<-s.done
	})
}

// formatLine builds one status line, keeping its visible width strictly
// below maxWidth (when maxWidth > 0) so the terminal does not wrap.
func (s *status) formatLine(frame rune, stage, elapsed string, maxWidth int) string {
	spinner := s.c.paint.Paint(tty.Cyan, string(frame))
	if total := s.pkgTotal.Load(); total > 0 {
		done := min(s.pkgDone.Load(), total)
		noun := "packages"
		if total == 1 {
			noun = "package"
		}
		if s.pkgDeps.Load() {
			noun = "packages & deps"
		}
		base := fmt.Sprintf("analyzing %d/%d %s", done, total, noun)
		msg := base
		if c := s.cached.Load(); c > 0 {
			msg = fmt.Sprintf("%s (%d cached)", base, c)
		}
		suffixLen := 3 + len(elapsed) // " · " + elapsed
		if maxWidth > 0 && 2+utf8.RuneCountInString(msg)+suffixLen >= maxWidth {
			msg = base
		}
		if maxWidth > 0 && 2+utf8.RuneCountInString(msg)+suffixLen >= maxWidth {
			avail := maxWidth - 1 - 2 - suffixLen
			if avail > 1 {
				r := []rune(msg)
				msg = string(r[:min(avail-1, len(r))]) + "…"
			} else {
				msg = ""
			}
		}
		if msg == "" {
			return fmt.Sprintf("%s %s", spinner, s.c.paint.Paint(tty.Dim, elapsed))
		}
		return fmt.Sprintf("%s %s %s %s", spinner, msg, s.c.paint.Paint(tty.Dim, "·"), s.c.paint.Paint(tty.Dim, elapsed))
	}
	msg := stage + "…"
	suffixLen := 1 + len(elapsed)
	if maxWidth > 0 && 2+utf8.RuneCountInString(msg)+suffixLen >= maxWidth {
		avail := maxWidth - 1 - 2 - suffixLen
		if avail > 1 {
			r := []rune(stage)
			msg = string(r[:min(avail-1, len(r))]) + "…"
		} else {
			msg = ""
		}
	}
	if msg == "" {
		return fmt.Sprintf("%s %s", spinner, s.c.paint.Paint(tty.Dim, elapsed))
	}
	return fmt.Sprintf("%s %s %s", spinner, msg, s.c.paint.Paint(tty.Dim, elapsed))
}

// loop draws the status line again and again until stop.
func (s *status) loop() {
	defer close(s.done)
	const eraseLine = "\r\x1b[K"
	frames := []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for i := 0; ; i++ {
		select {
		case <-s.quit:
			fmt.Fprint(s.c.w, eraseLine)
			return
		case <-ticker.C:
		}
		s.mu.Lock()
		stage := s.stage
		s.mu.Unlock()
		if stage == "" {
			continue
		}
		d := time.Since(s.start)
		var elapsed string
		if d < time.Minute {
			elapsed = fmt.Sprintf("%.1fs", d.Seconds())
		} else {
			elapsed = d.Round(time.Second).String()
		}
		line := s.formatLine(frames[i%len(frames)], stage, elapsed, tty.Width(s.c.w))
		fmt.Fprint(s.c.w, eraseLine+line)
	}
}
