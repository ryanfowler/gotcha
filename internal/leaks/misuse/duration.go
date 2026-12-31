package misuse

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds durations without a unit. They are a number of nanoseconds:
//
//	client := &http.Client{Timeout: 30}          // each request fails immediately
//	time.Sleep(time.Duration(cfg.IntervalSeconds)) // no pause

// CheckDurations reports the durations without a unit that code gives to the standard library.
func CheckDurations(c *inspect.Checker) {
	c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
		switch x := instr.(type) {
		case ssa.CallInstruction:
			callee := engine.CalleeOf(x.Common())
			if callee == nil {
				return
			}
			if i, ok := waits[c.FullName(callee)]; ok {
				checkDuration(c, fn, x.Common().Args[i], x.Pos(), callee.Name())
			}
		case *ssa.Store:
			addr, ok := x.Addr.(*ssa.FieldAddr)
			if !ok {
				return
			}
			if field, ok := engine.FieldVar(addr); ok && engine.TypeIs(field.Type(), "time.Duration") && timeouts[inspect.Pointee(addr.X.Type())+"."+field.Name()] {
				checkDuration(c, fn, x.Val, engine.PosOf(x), field.Name())
			}
		}
	})
}

// waits holds the functions that wait for a duration, and the index of the argument.
var waits = map[string]int{
	"time.Sleep":               0,
	"time.After":               0,
	"time.AfterFunc":           0,
	"time.NewTimer":            0,
	"time.NewTicker":           0,
	"time.Tick":                0,
	"(*time.Timer).Reset":      1,
	"(*time.Ticker).Reset":     1,
	"context.WithTimeout":      1,
	"context.WithTimeoutCause": 1,
	"net.DialTimeout":          2,
}

// timeouts holds the fields of the standard library that have a timeout. Each has the type time.Duration.
var timeouts = map[string]bool{
	"net/http.Client.Timeout":                  true,
	"net/http.Server.ReadTimeout":              true,
	"net/http.Server.ReadHeaderTimeout":        true,
	"net/http.Server.WriteTimeout":             true,
	"net/http.Server.IdleTimeout":              true,
	"net/http.Transport.IdleConnTimeout":       true,
	"net/http.Transport.TLSHandshakeTimeout":   true,
	"net/http.Transport.ResponseHeaderTimeout": true,
	"net/http.Transport.ExpectContinueTimeout": true,
	"net.Dialer.Timeout":                       true,
	"net.Dialer.KeepAlive":                     true,
}

// checkDuration reports v if it is a small constant, or a number whose name has a different unit.
func checkDuration(c *inspect.Checker, fn *ssa.Function, v ssa.Value, pos token.Pos, user string) {
	switch x := v.(type) {
	case *ssa.Const:
		if x.Value == nil {
			return
		}
		if n, ok := constant.Int64Val(constant.ToInt(x.Value)); ok && n > 1 && n < 1000 && !hasUnit(c, x.Value) {
			reportDuration(c, fn, pos, user, fmt.Sprintf("%d nanoseconds, because the number has no unit", n), "multiply it by a unit, such as time.Second")
		}
	case *ssa.Convert, *ssa.ChangeType:
		number := *x.(ssa.Instruction).Operands(nil)[0]
		if name := inspect.SourceName(number); hasOtherUnit(name) {
			f := reportDuration(c, fn, pos, user, name+" nanoseconds, although the name of the variable has a different unit", "multiply it by the unit, such as time.Second")
			f.Guess(name)
		}
	}
}

// hasUnit reports whether the duration n can have a unit in the source: the package uses time.Nanosecond, or an expression with the value n
// uses a different unit. The compiler replaces time.Millisecond / 50000 with 20.
func hasUnit(c *inspect.Checker, n constant.Value) bool {
	isUnit := func(node ast.Node) bool {
		name, ok := node.(*ast.Ident)
		if !ok {
			return false
		}
		unit, ok := c.Pass.TypesInfo.Uses[name].(*types.Const)
		return ok && unit.Pkg() != nil && unit.Pkg().Path() == "time" && engine.TypeIs(unit.Type(), "time.Duration")
	}
	for name := range c.Pass.TypesInfo.Uses {
		if name.Name == "Nanosecond" && isUnit(name) {
			return true
		}
	}
	for expr, tv := range c.Pass.TypesInfo.Types {
		if tv.Value != nil && engine.TypeIs(tv.Type, "time.Duration") && constant.Compare(tv.Value, token.EQL, n) {
			for node := range ast.Preorder(expr) {
				if isUnit(node) {
					return true
				}
			}
		}
	}
	return false
}

// These are the units of numbers that are not in nanoseconds, at the end of a name.
var (
	capitalUnits = inspect.Words("Second Seconds Sec Secs Minute Minutes Mins Hour Hours Millis Millisecond Milliseconds")
	lowerUnits   = inspect.Words("second seconds sec secs minute minutes mins hour hours millis ms millisecond milliseconds")
)

// hasOtherUnit reports whether name is that of a number that is not in nanoseconds, such as delaySeconds, delayMs or
// delay_ms. A name such as DelayMin does not count, because it is often a minimum.
func hasOtherUnit(name string) bool {
	for _, unit := range []string{"MS", "Ms"} {
		if before, ok := strings.CutSuffix(name, unit); ok && before != "" && inspect.IsLower(before[len(before)-1]) {
			return true
		}
	}
	for _, unit := range capitalUnits {
		if before, ok := strings.CutSuffix(name, unit); ok && !strings.HasSuffix(before, "_") {
			return true
		}
	}
	last := name[strings.LastIndexByte(name, '_')+1:]
	return slices.Contains(lowerUnits, last)
}

func reportDuration(c *inspect.Checker, fn *ssa.Function, pos token.Pos, user, what, fix string) *claim.Finding {
	return c.Emit(fn, report.RuleUnitlessDuration, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the duration of "+user+" has no unit",
		fmt.Sprintf("%s gets %s; %s", user, what, fix),
		[]report.Evidence{{Pos: pos, Label: "the code uses a number of nanoseconds here", Kind: report.StepConflict}})
}
