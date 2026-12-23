package leaks

import (
	"fmt"
	"go/constant"
	"regexp"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// layoutUsers holds the functions that get a time layout, and the index of the argument.
var layoutUsers = map[string]int{
	"(time.Time).Format":       1,
	"(time.Time).AppendFormat": 2,
	"time.Parse":               0,
	"time.ParseInLocation":     0,
}

// wrongLayouts holds the wrong elements of a layout.
var wrongLayouts = []struct {
	wrong  *regexp.Regexp
	except *regexp.Regexp // the layout is correct if it matches this
	what   string
}{
	{regexp.MustCompile(`(?:^|\D)(?:03|3)[:.]04`), regexp.MustCompile(`PM|pm`), "03 is the hour of a 12-hour clock, but the layout has no PM, so 15:00 looks like 03:00; use 15 for the hour"},
	{regexp.MustCompile(`15[:.]?01`), nil, "01 is the month, and not the minute; use 04 for the minute"},
	{regexp.MustCompile(`15:02`), nil, "02 is the day, and not the minute; use 04 for the minute"},
	{regexp.MustCompile(`15:05`), nil, "05 is the second, and not the minute; use 04 for the minute"},
	{regexp.MustCompile(`15:04:0[1-46]`), nil, "the last number is not the second; use 05 for the second"},
	{regexp.MustCompile(`[yY]{4}|%[YmdHMS]|HH:|\bDD\b|dd[-/.]MM`), nil, "the layout has elements of a different language; use the elements of the time 2006-01-02 15:04:05"},
}

// checkTimeLayouts reports the constant time layouts that have a wrong element.
func (c *checker) checkTimeLayouts() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				callee := calleeOf(&call.Call)
				if callee == nil {
					continue
				}
				i, ok := layoutUsers[callee.FullName()]
				if !ok {
					continue
				}
				layout, ok := call.Call.Args[i].(*ssa.Const)
				if !ok || layout.Value == nil {
					continue
				}
				text := constant.StringVal(layout.Value)
				for _, l := range wrongLayouts {
					if l.wrong.MatchString(text) && (l.except == nil || !l.except.MatchString(text)) {
						c.reportTimeLayout(fn, call, text, l.what)
						break
					}
				}
			}
		}
	}
}

func (c *checker) reportTimeLayout(fn *ssa.Function, call *ssa.Call, layout, what string) {
	c.emit(fn, report.RuleTimeLayout, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the time layout has a wrong element",
		fmt.Sprintf("the layout %q has a wrong element: %s", layout, what),
		[]report.Evidence{{Pos: call.Pos(), Label: "the code uses the layout here", Kind: report.StepConflict}})
}
