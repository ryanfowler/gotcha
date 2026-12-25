package misuse

import (
	"fmt"
	"go/constant"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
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
	in   func(layout string) bool
	what string
}{
	{lacksPM, "03 is the hour of a 12-hour clock, but the layout has no PM, so 15:00 looks like 03:00; use 15 for the hour"},
	{hasOneOf("1501 15:01 15.01"), "01 is the month, and not the minute; use 04 for the minute"},
	{hasOneOf("15:02"), "02 is the day, and not the minute; use 04 for the minute"},
	{hasOneOf("15:05"), "05 is the second, and not the minute; use 04 for the minute"},
	{hasOneOf("15:04:01 15:04:02 15:04:03 15:04:04 15:04:06"), "the last number is not the second; use 05 for the second"},
	{hasOtherSyntax, "the layout has elements of a different language; use the elements of the time 2006-01-02 15:04:05"},
}

func hasOneOf(elements string) func(layout string) bool {
	return inspect.NameWords{MatchCase: true, Contains: inspect.Words(elements)}.Matches
}

// lacksPM reports whether layout has the hour of a 12-hour clock, but does not show the half of the day.
func lacksPM(layout string) bool {
	if strings.Contains(layout, "PM") || strings.Contains(layout, "pm") {
		return false
	}
	for _, minute := range []string{":04", ".04"} {
		for before, rest, ok := strings.Cut(layout, minute); ok; before, rest, ok = strings.Cut(rest, minute) {
			hour := before[len(strings.TrimRight(before, inspect.Digits)):]
			if hour == "3" || hour == "03" {
				return true
			}
		}
	}
	return false
}

// otherSyntax matches elements such as %Y and HH, which the package time does not know.
var otherSyntax = inspect.NameWords{MatchCase: true, Contains: inspect.Words("%Y %m %d %H %M %S HH: dd-MM dd/MM dd.MM")}

// hasOtherSyntax reports whether layout has elements of a different language, such as yyyy-MM-dd.
func hasOtherSyntax(layout string) bool {
	notInWord := func(r rune) bool { return !strings.ContainsRune(inspect.WordBytes, r) }
	return otherSyntax.Matches(layout) || strings.Contains(strings.ToLower(layout), "yyyy") ||
		slices.Contains(strings.FieldsFunc(layout, notInWord), "DD")
}

// CheckTimeLayouts reports the constant time layouts that have a wrong element.
func CheckTimeLayouts(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		i, ok := layoutUsers[name]
		if !ok {
			return
		}
		layout, ok := call.Call.Args[i].(*ssa.Const)
		if !ok || layout.Value == nil {
			return
		}
		text := constant.StringVal(layout.Value)
		for _, l := range wrongLayouts {
			if l.in(text) {
				reportTimeLayout(c, fn, call, text, l.what)
				return
			}
		}
	})
}

func reportTimeLayout(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, layout, what string) {
	c.Emit(fn, report.RuleTimeLayout, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the time layout has a wrong element",
		fmt.Sprintf("the layout %q has a wrong element: %s", layout, what),
		[]report.Evidence{{Pos: call.Pos(), Label: "the code uses the layout here", Kind: report.StepConflict}})
}
