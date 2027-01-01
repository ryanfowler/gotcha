package cli

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/tty"
	"github.com/ryanfowler/gotcha/internal/ui"
)

// serve implements "gotcha --serve". It runs until ctx is done or the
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
		lc, err := loadConfig(opts.dir, opts.configPath, set["config"])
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
		rep = rep.With(report.OneAtPlace(report.Group(rep.Findings)), rep.LockMatrices)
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
		paint.Paint(tty.Green, "gotcha:"), report.Plural(rep.Summary.Total, "finding"), rep.Summary.Structs, rep.Root)
	fmt.Fprintf(stdout, "%s open %s %s\n", paint.Paint(tty.Green, "gotcha:"),
		paint.Paint(tty.Underline, "http://"+ln.Addr().String()), paint.Paint(tty.Dim, "(Ctrl+C to stop)"))

	ctx, stop := untilInterrupt(ctx)
	defer stop()
	if err := server.Serve(ctx, ln); err != nil {
		return fail(err)
	}
	return ExitClean
}
