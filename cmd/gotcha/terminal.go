package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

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

// writeUsage writes the help text of gotcha.
func writeUsage(w io.Writer, paint tty.Painter) {
	heading := func(s string) string { return paint.Paint(tty.Bold, s) }
	row := func(command, text string) string {
		pad := strings.Repeat(" ", max(44-len(command), 1))
		return "  " + paint.Paint(tty.Cyan, command) + pad + text + "\n"
	}
	fmt.Fprint(w, paint.Paint(tty.Bold, "gotcha")+" finds lock, data-race, and unsafe-pointer defects in Go code.\n\n"+
		heading("Usage:")+"\n"+
		row("gotcha check [flags] [packages]", "analyze packages and report findings")+
		row("gotcha serve [flags] [packages]", "analyze packages and show the results in a browser")+
		row("gotcha explain [rule]", "describe one rule, or list all rules")+
		row("gotcha version", "print the version")+
		"\n"+heading("Examples:")+"\n"+
		row("gotcha check ./...", "check all packages of the module")+
		row("gotcha check -enable=races ./internal/...", "run only the races module")+
		row("gotcha check -diff-base=main ./...", "report only the files changed since main")+
		row("gotcha check -format=sarif -out=out.sarif .", "write a SARIF file")+
		row("gotcha serve ./...", "browse the findings and the lock matrices")+
		"\nThe package patterns are those of the go command; the default is \".\".\n"+
		"Put the flags before the packages.\n"+
		"Run \"gotcha check -h\" or \"gotcha serve -h\" for the flags.\n")
}

// writeFlags writes the help text of a subcommand: one paragraph for
// each flag, wrapped to the width of the terminal w.
func writeFlags(w io.Writer, fs *flag.FlagSet, paint tty.Painter) {
	width := 80
	if n := tty.Width(w); n > 0 {
		width = min(max(n, 40), 100)
	}
	const indent = "      "
	fmt.Fprintf(w, "%s %s [flags] [packages]\n\n%s\n", paint.Paint(tty.Bold, "Usage:"), fs.Name(), paint.Paint(tty.Bold, "Flags:"))
	fs.VisitAll(func(f *flag.Flag) {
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
	})
}

// status shows the current stage of a long operation on one terminal
// line, with the elapsed time. A nil status shows nothing.
type status struct {
	c     *console
	start time.Time
	quit  chan struct{}
	done  chan struct{}
	once  sync.Once

	mu    sync.Mutex
	stage string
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

// set changes the stage that the status line names.
func (s *status) set(stage string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.stage = stage
	s.mu.Unlock()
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
		fmt.Fprintf(s.c.w, "%s%s %s… %s", eraseLine, s.c.paint.Paint(tty.Cyan, string(frames[i%len(frames)])), stage,
			s.c.paint.Paint(tty.Dim, time.Since(s.start).Truncate(time.Second).String()))
	}
}
