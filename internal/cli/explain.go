package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
	"github.com/ryanfowler/gotcha/internal/tty"
)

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
				mark := map[report.Selection]string{report.OnRequest: "(opt-in)", report.IfSupported: "(if supported)", report.IfProven: "(if proven)"}[rule.Selection]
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
		footer := `Run "gotcha explain <rule>" to see details, or "--enable=<module>,<rule>" for opt-in rules. "--enable=all" runs every rule.`
		fmt.Fprintln(stdout)
		if wrapTTY {
			for _, line := range tty.Wrap(footer, width) {
				fmt.Fprintln(stdout, paint.Paint(tty.Dim, line))
			}
		} else {
			fmt.Fprintln(stdout, paint.Paint(tty.Dim, footer))
		}
		return ExitClean
	}
	rule, ok := report.LookupRule(args[0])
	if !ok || len(args) > 1 {
		newConsole(stderr, color).errorf("unknown rule %q; run \"gotcha explain\" to see the rules", strings.Join(args, " "))
		return ExitError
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
		paragraph("Opt-in rule: runs only when explicitly requested.")
		fmt.Fprintf(stdout, "  Run it:       gotcha --enable=%s,%s ./...\n", rule.Module, rule.ID)
	case report.IfSupported:
		paragraph(fmt.Sprintf("Runs by default with the %s module, reporting only findings backed by whole-program evidence. Naming it explicitly reports all findings.", rule.Module))
		fmt.Fprintf(stdout, "  Report all:   gotcha --enable=%s,%s ./...\n", rule.Module, rule.ID)
		fmt.Fprintf(stdout, "  Turn it off:  gotcha --disable=%s ./...\n", rule.ID)
	case report.IfProven:
		paragraph(fmt.Sprintf("Runs by default with the %s module, reporting only proven findings. Naming it explicitly reports all findings.", rule.Module))
		fmt.Fprintf(stdout, "  Report all:   gotcha --enable=%s,%s ./...\n", rule.Module, rule.ID)
		fmt.Fprintf(stdout, "  Turn it off:  gotcha --disable=%s ./...\n", rule.ID)
	default:
		paragraph(fmt.Sprintf("Runs by default with the %s module.", rule.Module))
		fmt.Fprintf(stdout, "  Turn it off:  gotcha --disable=%s ./...\n", rule.ID)
	}
	if rule.HarmlessInTests {
		paragraph("The findings in _test.go files are hidden also with --include-tests, because they usually have no practical effect there. Naming the rule explicitly, or --confidence=unsupported, shows them.")
	}
	fmt.Fprintf(stdout, "\n%s\n", paint.Paint(tty.Bold, "How to ignore one finding:"))
	paragraph("Add this comment on the reported line or directly above it:")
	fmt.Fprintf(stdout, "  //gotcha:ignore %s <reason>\n", rule.ID)
	return ExitClean
}
