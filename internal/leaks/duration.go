package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds durations without a unit. They are a number of nanoseconds:
//
//	client := &http.Client{Timeout: 30}          // each request fails immediately
//	time.Sleep(time.Duration(cfg.IntervalSeconds)) // no pause

// checkDurations reports the durations without a unit that code gives to the standard library.
func (c *checker) checkDurations() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case ssa.CallInstruction:
					callee := calleeOf(x.Common())
					if callee == nil {
						continue
					}
					if i, ok := waits[c.fullName(callee)]; ok {
						c.checkDuration(fn, x.Common().Args[i], x.Pos(), callee.Name())
					}
				case *ssa.Store:
					addr, ok := x.Addr.(*ssa.FieldAddr)
					if !ok {
						continue
					}
					if field, ok := engine.FieldVar(addr); ok && engine.TypeIs(field.Type(), "time.Duration") && timeouts[pointee(addr.X.Type())+"."+field.Name()] {
						c.checkDuration(fn, x.Val, engine.PosOf(x), field.Name())
					}
				}
			}
		}
	}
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
func (c *checker) checkDuration(fn *ssa.Function, v ssa.Value, pos token.Pos, user string) {
	switch x := v.(type) {
	case *ssa.Const:
		if x.Value == nil {
			return
		}
		if n, ok := constant.Int64Val(constant.ToInt(x.Value)); ok && n > 1 && n < 1000 && !c.namesNanosecond() {
			c.reportDuration(fn, pos, user, fmt.Sprintf("%d nanoseconds, because the number has no unit", n), "multiply it by a unit, such as time.Second")
		}
	case *ssa.Convert, *ssa.ChangeType:
		number := *x.(ssa.Instruction).Operands(nil)[0]
		if name := sourceName(number); hasOtherUnit(name) {
			c.reportDuration(fn, pos, user, name+" nanoseconds, although the name of the variable has a different unit", "multiply it by the unit, such as time.Second")
		}
	}
}

// namesNanosecond reports whether the package uses time.Nanosecond. The compiler replaces
// 10 * time.Nanosecond with 10, so the rule cannot know if a constant has a unit.
func (c *checker) namesNanosecond() bool {
	for _, obj := range c.pass.TypesInfo.Uses {
		if unit, ok := obj.(*types.Const); ok && unit.Name() == "Nanosecond" && unit.Pkg() != nil && unit.Pkg().Path() == "time" {
			return true
		}
	}
	return false
}

// These are the units of numbers that are not in nanoseconds, at the end of a name.
var (
	capitalUnits = words("Second Seconds Sec Secs Minute Minutes Mins Hour Hours Millis Millisecond Milliseconds")
	lowerUnits   = words("second seconds sec secs minute minutes mins hour hours millis ms millisecond milliseconds")
)

// hasOtherUnit reports whether name is that of a number that is not in nanoseconds, such as delaySeconds, delayMs or
// delay_ms. A name such as DelayMin does not count, because it is often a minimum.
func hasOtherUnit(name string) bool {
	for _, unit := range []string{"MS", "Ms"} {
		if before, ok := strings.CutSuffix(name, unit); ok && before != "" && isLower(before[len(before)-1]) {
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

// sourceName returns the name of the variable or field that v comes from, or an empty text. A number with
// its own type, such as the duration of a configuration file, has its own unit, so it gives an empty text.
func sourceName(v ssa.Value) string {
	if _, ok := types.Unalias(v.Type()).(*types.Named); ok {
		return ""
	}
	return variableName(v)
}

// variableName returns the name of the variable or field that v comes from, or an empty text.
func variableName(v ssa.Value) string {
	switch x := v.(type) {
	case *ssa.Convert:
		return sourceName(x.X)
	case *ssa.ChangeType:
		return sourceName(x.X)
	case *ssa.Parameter:
		return x.Name()
	case *ssa.Global:
		return x.Name()
	case *ssa.Alloc:
		return x.Comment
	case *ssa.Phi:
		return x.Comment
	case *ssa.FreeVar:
		return x.Name()
	case *ssa.FieldAddr:
		if field, ok := engine.FieldVar(x); ok {
			return field.Name()
		}
	case *ssa.Field:
		return x.X.Type().Underlying().(*types.Struct).Field(x.Field).Name()
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return variableName(x.X)
		}
	}
	return ""
}

func (c *checker) reportDuration(fn *ssa.Function, pos token.Pos, user, what, fix string) {
	c.emit(fn, report.RuleUnitlessDuration, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the duration of "+user+" has no unit",
		fmt.Sprintf("%s gets %s; %s", user, what, fix),
		[]report.Evidence{{Pos: pos, Label: "the code uses a number of nanoseconds here", Kind: report.StepConflict}})
}
