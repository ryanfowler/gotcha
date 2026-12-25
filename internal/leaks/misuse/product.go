package misuse

import (
	"fmt"
	"go/constant"
	"go/token"
	"time"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckDurationProducts reports a duration that already has a unit, and that the code multiplies by a unit:
//
//	timeout, err := time.ParseDuration(text)
//	ctx, cancel := context.WithTimeout(ctx, timeout*time.Second) // a billion times too long
//
// The product usually does not fit in 64 bits, so its value can also be negative.
func CheckDurationProducts(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				number, unit := timesUnit(instr)
				if number == nil {
					continue
				}
				if source := completeDuration(number); source != "" {
					reportProduct(c, fn, instr.(*ssa.BinOp), source, unit)
				}
			}
		}
	}
}

// timesUnit returns the number that instr multiplies by a unit of time, and the unit. It ignores time.Microsecond,
// which has the same value as the usual factor 1000.
func timesUnit(instr ssa.Instruction) (number ssa.Value, unit time.Duration) {
	x, ok := instr.(*ssa.BinOp)
	if !ok || x.Op != token.MUL || !engine.TypeIs(x.Type(), "time.Duration") {
		return nil, 0
	}
	for _, pair := range [][2]ssa.Value{{x.X, x.Y}, {x.Y, x.X}} {
		k, ok := pair[1].(*ssa.Const)
		if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
			continue
		}
		switch d := time.Duration(k.Int64()); d {
		case time.Millisecond, time.Second, time.Minute, time.Hour:
			return pair[0], d
		}
	}
	return nil, 0
}

// completeDuration returns a text for the source of v if v is a duration with a unit, or an empty text.
func completeDuration(v ssa.Value) string {
	switch x := v.(type) {
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index == 0 {
			return durationSource(call)
		}
	case *ssa.Call:
		return durationSource(x)
	case *ssa.UnOp:
		if call, ok := flagPointer(x.X).(*ssa.Call); ok && x.Op == token.MUL {
			return durationSource(call)
		}
	case *ssa.BinOp:
		if number, _ := timesUnit(x); number != nil {
			return "the first product"
		}
	}
	return ""
}

// flagPointer returns the first value of the package variable that v reads, or v itself.
func flagPointer(v ssa.Value) ssa.Value {
	load, ok := v.(*ssa.UnOp)
	if !ok {
		return v
	}
	global, ok := load.X.(*ssa.Global)
	if !ok || global.Pkg.Func("init") == nil {
		return v
	}
	for _, b := range global.Pkg.Func("init").Blocks {
		for _, instr := range b.Instrs {
			if store, ok := instr.(*ssa.Store); ok && store.Addr == global {
				return store.Val
			}
		}
	}
	return v
}

// durationSource returns the name of the called function if it gives a duration with a unit.
func durationSource(call *ssa.Call) string {
	callee := inspect.CalleeOf(&call.Call)
	if callee == nil {
		return ""
	}
	switch name := callee.FullName(); name {
	case "time.ParseDuration", "time.Since", "time.Until", "(time.Time).Sub", "flag.Duration", "(*flag.FlagSet).Duration":
		return name
	}
	return ""
}

func reportProduct(c *inspect.Checker, fn *ssa.Function, product *ssa.BinOp, source string, unit time.Duration) {
	c.Emit(fn, report.RuleDurationProduct, product.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code multiplies a duration by a unit two times",
		fmt.Sprintf("the value from %s is already a duration with a unit, so the product with the unit %s is much too large; remove the unit", source, unit),
		[]report.Evidence{{Pos: product.Pos(), Label: "the value already has a unit", Kind: report.StepConflict}})
}
