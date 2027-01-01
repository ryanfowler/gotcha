package misuse

import (
	"fmt"
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// unitOfArgument has the units of the arguments that are a number of time units. The key of the inner map is the index.
var unitOfArgument = map[string]map[int]inspect.TimeUnit{
	"time.Unix":      {0: 0, 1: 9},
	"time.UnixMilli": {0: 3},
	"time.UnixMicro": {0: 6},
	"(*github.com/gin-gonic/gin.Context).SetCookie": {3: 0}, // the maximum age
}

// CheckTimeUnits reports a calculation with two times that have different units:
//
//	expires := time.Now().Unix() + int64(24*time.Hour) // seconds and nanoseconds
//
// It also reports a time that has a different unit than the function or the field that gets it:
//
//	cookie := &http.Cookie{MaxAge: int(24 * time.Hour)} // 2.7 million years
func CheckTimeUnits(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if !joinsUnits(x.Op) {
					break
				}
				a, okA := inspect.UnitOf(x.X, 0)
				b, okB := inspect.UnitOf(x.Y, 0)
				if !okB && okA {
					b, okB = unitOfConstant(x, x.Y, a)
				} else if !okA && okB {
					a, okA = unitOfConstant(x, x.X, b)
				}
				if okA && okB && a != b {
					reportTimeUnits(c, fn, x.Pos(), fmt.Sprintf("the first number is in %s, but the second number is in %s", a, b))
				}
			case *ssa.Call:
				callee := engine.CalleeOf(&x.Call)
				if callee == nil {
					break
				}
				units := unitOfArgument[c.FullName(callee)]
				for i, arg := range x.Call.Args { // in order, because only the first finding at a position counts
					want, hasUnit := units[i]
					if !hasUnit {
						continue
					}
					if got, ok := inspect.UnitOfNumber(arg); ok && got != want {
						reportTimeUnits(c, fn, x.Pos(), fmt.Sprintf("%s needs a number of %s here, but gets a number of %s", callee.FullName(), want, got))
					}
				}
			case *ssa.Store:
				addr, ok := x.Addr.(*ssa.FieldAddr)
				if !ok || !engine.PointsTo(addr.X.Type(), inspect.CookieTypes...) {
					break
				}
				field, ok := engine.FieldVar(addr)
				if got, isTime := inspect.UnitOfNumber(x.Val); ok && field.Name() == "MaxAge" && isTime && got != 0 {
					reportTimeUnits(c, fn, engine.PosOf(x), fmt.Sprintf("the maximum age of a cookie is a number of seconds, but the code gives a number of %s", got))
				}
			}
			return false
		})
	}
}

// joinsUnits reports whether the operands of op must have the same unit.
func joinsUnits(op token.Token) bool {
	switch op {
	case token.ADD, token.SUB, token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
		return true
	}
	return false
}

// unitOfConstant returns the unit of a constant that sum adds to a number of seconds or milliseconds. A constant such as
// int64(time.Hour) has no unit in the program, but it is too large for a number of seconds: 10^10 seconds are 300 years.
func unitOfConstant(sum *ssa.BinOp, v ssa.Value, other inspect.TimeUnit) (inspect.TimeUnit, bool) {
	if sum.Op != token.ADD && sum.Op != token.SUB || other > 3 || !inspect.IsNanoseconds(v) || other == 3 && v.(*ssa.Const).Int64() < 1e13 {
		return 0, false
	}
	return 9, true
}

func reportTimeUnits(c *inspect.Checker, fn *ssa.Function, pos token.Pos, why string) {
	c.Emit(fn, report.RuleMixedTimeUnits, pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"a calculation uses two different units of time", why+", so the result is wrong",
		[]report.Evidence{{Pos: pos, Label: "the units are different here", Kind: report.StepConflict}})
}
