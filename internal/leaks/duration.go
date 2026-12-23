package leaks

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"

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
					if i, ok := waits[callee.FullName()]; ok {
						c.checkDuration(fn, x.Common().Args[i], x.Pos(), callee.Name())
					}
				case *ssa.Store:
					addr, ok := x.Addr.(*ssa.FieldAddr)
					if !ok {
						continue
					}
					if field, ok := engine.FieldVar(addr); ok && timeouts[pointee(addr.X.Type())+"."+field.Name()] {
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

// timeouts holds the fields of the standard library that have a timeout.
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
		if n, ok := constant.Int64Val(constant.ToInt(x.Value)); ok && n > 1 && n < 1000 && !namesNanosecond(fn) {
			c.reportDuration(fn, pos, user, fmt.Sprintf("%d nanoseconds, because the number has no unit", n), "multiply it by a unit, such as time.Second")
		}
	case *ssa.Convert, *ssa.ChangeType:
		number := *x.(ssa.Instruction).Operands(nil)[0]
		if _, ok := types.Unalias(number.Type()).(*types.Basic); !ok {
			return // a number with its own type, such as the duration of a configuration file, has its own unit
		}
		if name := sourceName(number); otherUnit.MatchString(name) {
			c.reportDuration(fn, pos, user, name+" nanoseconds, although the name of the variable has a different unit", "multiply it by the unit, such as time.Second")
		}
	}
}

// namesNanosecond reports whether fn uses time.Nanosecond. The compiler replaces 10 * time.Nanosecond with 10.
func namesNanosecond(fn *ssa.Function) (found bool) {
	syntax := fn.Syntax()
	if syntax == nil {
		return false
	}
	ast.Inspect(syntax, func(n ast.Node) bool {
		if name, ok := n.(*ast.Ident); ok && name.Name == "Nanosecond" {
			found = true
		}
		return !found
	})
	return found
}

// otherUnit matches the names of numbers that are not in nanoseconds.
var otherUnit = regexp.MustCompile(`(?:[a-z](?:Seconds?|Secs?|Minutes?|Mins?|Hours?|Millis|MS|Ms|Milliseconds?)|_(?:seconds?|secs?|minutes?|mins?|hours?|millis|ms|milliseconds?))$|^(?:seconds?|secs?|minutes?|millis|ms|milliseconds?)$`)

// sourceName returns the name of the variable or field that v comes from, or an empty text.
func sourceName(v ssa.Value) string {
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
			return sourceName(x.X)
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
