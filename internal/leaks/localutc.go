package leaks

import (
	"go/token"
	"iter"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// zoneElement matches a layout that has a time zone.
	zoneElement = nameWords{matchCase: true, contains: words("MST Z07 -07 +07")}
	// givesLocal matches the functions that give a local time.
	givesLocal = newFuncSet(map[string]string{
		"time":        "Now Unix UnixMilli UnixMicro",
		"(time.Time)": "Local",
	})
	// keepsZone matches the methods whose result has the time zone of the receiver.
	keepsZone = newFuncSet(map[string]string{"(time.Time)": "Add AddDate Truncate Round"})
)

// checkLocalTimeAsUTC reports the code that uses the clock of the local time zone as if it were UTC:
//
//	time.Now().Format("2006-01-02T15:04:05Z") // the Z is only a letter
//
//	today, _ := time.Parse("2006-01-02", time.Now().Format("2006-01-02")) // midnight in UTC
//	time.Since(today)
func (c *checker) checkLocalTimeAsUTC() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		switch name {
		case "(time.Time).Format":
			layout, ok := stringConst(call.Call.Args[1])
			if made := localTimeMaker(call.Call.Args[0]); ok && made != nil && saysUTC(call, layout) {
				c.reportLocalTimeAsUTC(fn, call, made, "a local time has the sign of UTC",
					"the Z after the time says that it is in UTC, but "+calleeOf(&made.Call).Name()+" at "+c.at(made.Pos())+" gives a local time, and Format does not change it; call UTC before Format")
			}
		case "time.Parse":
			layout, ok := stringConst(call.Call.Args[0])
			text, isCall := engine.Origin(call.Call.Args[1]).(*ssa.Call)
			if !ok || !isCall || zoneElement.matches(layout) || !engine.FuncIs(calleeOf(&text.Call), "(time.Time).Format") {
				return
			}
			if made := localTimeMaker(text.Call.Args[0]); made != nil && usesInstant(call) {
				c.reportLocalTimeAsUTC(fn, call, made, "time.Parse reads a local time as UTC",
					"the text is the local time of "+calleeOf(&made.Call).Name()+" at "+c.at(made.Pos())+", but Parse gives a time in UTC if the text has no time zone, so the result is wrong by the offset of the local time zone; use ParseInLocation with time.Local")
			}
		}
	})
}

func (c *checker) reportLocalTimeAsUTC(fn *ssa.Function, call, made *ssa.Call, title, why string) {
	if c.setsLocalZone() {
		return
	}
	c.emit(fn, report.RuleLocalTimeAsUTC, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg), title, why,
		[]report.Evidence{
			{Pos: made.Pos(), Label: "this time is local"},
			{Pos: call.Pos(), Label: "the code uses it as a time in UTC", Kind: report.StepConflict},
		})
}

// usesInstant reports whether the code uses the time that parse gives as a point in time, together with the clock or as
// a number of seconds. A date that the code only writes, or compares with a different date, is correct.
func usesInstant(parse *ssa.Call) bool {
	isClock := func(v ssa.Value) bool { return localTimeMaker(v) != nil }
	for t := range sameZone(parse) {
		for _, ref := range *t.Referrers() {
			call, ok := ref.(*ssa.Call)
			if !ok || calleeOf(&call.Call) == nil {
				continue
			}
			switch calleeOf(&call.Call).FullName() {
			case "time.Since", "time.Until":
				return true
			case "(time.Time).Unix", "(time.Time).UnixNano", "(time.Time).UnixMilli", "(time.Time).UnixMicro":
				if !isComparedWithDate(call) {
					return true
				}
			case "(time.Time).Sub", "(time.Time).Before", "(time.Time).After", "(time.Time).Compare":
				if slices.ContainsFunc(call.Call.Args, isClock) {
					return true
				}
			}
		}
	}
	return false
}

// isComparedWithDate reports whether the code compares the number seconds with a number that does not come from the
// clock, or subtracts them. The result is correct if both numbers come from dates in UTC.
func isComparedWithDate(seconds *ssa.Call) bool {
	return slices.ContainsFunc(*seconds.Referrers(), func(ref ssa.Instruction) bool {
		x, ok := ref.(*ssa.BinOp)
		if !ok || !slices.Contains([]token.Token{token.SUB, token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ}, x.Op) {
			return false
		}
		other := x.X
		if other == seconds {
			other = x.Y
		}
		number, ok := engine.Origin(other).(*ssa.Call)
		if !ok {
			return true
		}
		_, t := methodCall(&number.Call)
		return t == nil || localTimeMaker(t) == nil
	})
}

// sameZone gives the time of parse, and the times that the code makes from it without a change of the time zone.
func sameZone(parse *ssa.Call) iter.Seq[ssa.Value] {
	return func(yield func(ssa.Value) bool) {
		var times []ssa.Value
		for _, ref := range *parse.Referrers() {
			if x, ok := ref.(*ssa.Extract); ok && x.Index == 0 {
				times = append(times, x)
			}
		}
		for i := 0; i < len(times) && i < engine.MaxSteps; i++ {
			if !yield(times[i]) {
				return
			}
			for _, ref := range *times[i].Referrers() {
				if call, ok := ref.(*ssa.Call); ok && keepsZone.hasFunc(calleeOf(&call.Call)) {
					times = append(times, call)
				}
			}
		}
	}
}

// endsWithClock reports whether the last element of layout is a minute or a second, such as 05 or 05.000.
func endsWithClock(layout string) bool {
	if i := strings.LastIndexAny(layout, ".,"); i >= 0 && (madeOf(layout[i+1:], "0") || madeOf(layout[i+1:], "9")) {
		return strings.HasSuffix(layout[:i], "05")
	}
	return strings.HasSuffix(layout, "04") || strings.HasSuffix(layout, "05")
}

// saysUTC reports whether the text that format makes has the letter Z directly after the time of day. The Z is in the
// layout, or the code adds it to the text.
func saysUTC(format *ssa.Call, layout string) bool {
	if clock, after, ok := strings.Cut(layout, "Z"); ok {
		// The Z can be a part of an element such as Z07:00, or of a word.
		return endsWithClock(clock) && !strings.HasPrefix(after, "07") && (after == "" || !strings.Contains(letters, after[:1]))
	}
	return endsWithClock(layout) && slices.ContainsFunc(*format.Referrers(), func(ref ssa.Instruction) bool {
		sum, ok := ref.(*ssa.BinOp)
		if !ok || sum.Op != token.ADD || sum.X != format {
			return false
		}
		end, ok := stringConst(sum.Y)
		return ok && (end == "Z" || strings.HasPrefix(end, "Z\""))
	})
}

// localTimeMaker returns the call that gives t in the local time zone, or nil if the zone can be a different one.
func localTimeMaker(t ssa.Value) *ssa.Call {
	for range engine.MaxSteps {
		call, ok := engine.Origin(t).(*ssa.Call)
		if !ok || calleeOf(&call.Call) == nil {
			return nil
		}
		name := calleeOf(&call.Call).FullName()
		if givesLocal.has(name) {
			return call
		}
		if !keepsZone.has(name) {
			return nil
		}
		t = call.Call.Args[0]
	}
	return nil
}

// setsLocalZone reports whether the program selects its local time zone, usually UTC.
func (c *checker) setsLocalZone() bool {
	return slices.ContainsFunc(c.prog.Funcs, func(fn *ssa.Function) bool {
		return anyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Store:
				variable, ok := x.Addr.(*ssa.Global)
				return ok && variable.String() == "time.Local"
			case *ssa.Call:
				if callee := calleeOf(&x.Call); engine.FuncIs(callee, "os.Setenv") {
					key, _ := stringConst(x.Call.Args[0])
					return key == "TZ"
				}
			}
			return false
		})
	})
}
