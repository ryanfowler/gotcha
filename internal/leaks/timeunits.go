package leaks

import (
	"fmt"
	"go/constant"
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A timeUnit is the number of decimal places of a number of seconds: 0 for seconds, 3 for milliseconds, and 9 for
// nanoseconds.
type timeUnit int

func (u timeUnit) String() string {
	switch u {
	case 0:
		return "seconds"
	case 3:
		return "milliseconds"
	case 6:
		return "microseconds"
	case 9:
		return "nanoseconds"
	}
	return fmt.Sprintf("10^%d seconds", -int(u))
}

// unitOfMethod has the unit of the results of the methods for a time and a duration.
var unitOfMethod = map[string]timeUnit{
	"(time.Time).Unix":             0,
	"(time.Time).UnixMilli":        3,
	"(time.Time).UnixMicro":        6,
	"(time.Time).UnixNano":         9,
	"(time.Duration).Seconds":      0,
	"(time.Duration).Milliseconds": 3,
	"(time.Duration).Microseconds": 6,
	"(time.Duration).Nanoseconds":  9,
}

// unitOfArgument has the units of the arguments that are a number of time units. The key of the inner map is the index.
var unitOfArgument = map[string]map[int]timeUnit{
	"time.Unix":      {0: 0, 1: 9},
	"time.UnixMilli": {0: 3},
	"time.UnixMicro": {0: 6},
	"(*github.com/gin-gonic/gin.Context).SetCookie": {3: 0}, // the maximum age
}

// cookieTypes has the types with a field MaxAge, which is a number of seconds.
var cookieTypes = []string{"net/http.Cookie", "github.com/gorilla/sessions.Options", "github.com/gin-contrib/sessions.Options"}

// checkTimeUnits reports a calculation with two times that have different units:
//
//	expires := time.Now().Unix() + int64(24*time.Hour) // seconds and nanoseconds
//
// It also reports a time that has a different unit than the function or the field that gets it:
//
//	cookie := &http.Cookie{MaxAge: int(24 * time.Hour)} // 2.7 million years
func (c *checker) checkTimeUnits() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		anyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if !joinsUnits(x.Op) {
					break
				}
				a, okA := unitOf(x.X, 0)
				b, okB := unitOf(x.Y, 0)
				if !okB && okA {
					b, okB = unitOfConstant(x, x.Y, a)
				} else if !okA && okB {
					a, okA = unitOfConstant(x, x.X, b)
				}
				if okA && okB && a != b {
					c.reportTimeUnits(fn, x.Pos(), fmt.Sprintf("the first number is in %s, but the second number is in %s", a, b))
				}
			case *ssa.Call:
				callee := calleeOf(&x.Call)
				if callee == nil {
					break
				}
				for i, want := range unitOfArgument[c.fullName(callee)] {
					if got, ok := unitOfNumber(x.Call.Args[i]); ok && got != want {
						c.reportTimeUnits(fn, x.Pos(), fmt.Sprintf("%s needs a number of %s here, but gets a number of %s", callee.FullName(), want, got))
					}
				}
			case *ssa.Store:
				addr, ok := x.Addr.(*ssa.FieldAddr)
				if !ok || !pointsTo(addr.X.Type(), cookieTypes...) {
					break
				}
				field, ok := engine.FieldVar(addr)
				if got, isTime := unitOfNumber(x.Val); ok && field.Name() == "MaxAge" && isTime && got != 0 {
					c.reportTimeUnits(fn, engine.PosOf(x), fmt.Sprintf("the maximum age of a cookie is a number of seconds, but the code gives a number of %s", got))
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

// unitOf returns the unit of the number v, if v comes from a time or a duration.
func unitOf(v ssa.Value, depth int) (unit timeUnit, ok bool) {
	if depth > 10 {
		return 0, false
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.Call:
		if callee := calleeOf(&x.Call); callee != nil {
			unit, ok = unitOfMethod[callee.FullName()]
		}
		return unit, ok
	case *ssa.Convert:
		return unitOf(x.X, depth+1)
	case *ssa.BinOp:
		switch x.Op {
		case token.ADD, token.SUB:
			if unit, ok := unitOf(x.X, depth+1); ok {
				return unit, true
			}
			return unitOf(x.Y, depth+1)
		case token.MUL, token.QUO:
			unit, ok := unitOf(x.X, depth+1)
			factor := x.Y
			if !ok && x.Op == token.MUL {
				unit, ok = unitOf(x.Y, depth+1)
				factor = x.X
			}
			places, power := powerOfTen(factor)
			if x.Op == token.QUO {
				places = -places
			}
			return unit + timeUnit(places), ok && power
		}
	}
	return 0, false
}

// unitOfNumber returns the unit of a number that a function or a field gets. A duration that the code only converts is a
// number of nanoseconds.
func unitOfNumber(v ssa.Value) (timeUnit, bool) {
	if unit, ok := unitOf(v, 0); ok {
		return unit, true
	}
	if isNanoseconds(v) {
		return 9, true
	}
	d := convertedDuration(v)
	if d == nil {
		return 0, false
	}
	switch from := engine.Origin(d).(type) {
	case *ssa.Convert, *ssa.Const, *ssa.Phi:
		return 0, false // time.Duration(n) has the unit of n
	case *ssa.BinOp:
		// A quotient such as d / time.Second is a number of seconds. A product with a unit is a duration.
		return 9, from.Op == token.MUL && (isTimeUnit(from.X) || isTimeUnit(from.Y))
	}
	return 9, true
}

// convertedDuration returns the duration d in a conversion such as int(d) or int(int64(d)). It returns nil for a different
// value.
func convertedDuration(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.Convert:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		default:
			return nil
		}
		if engine.TypeIs(v.Type(), "time.Duration") {
			return v
		}
	}
}

// powerOfTen returns the exponent n of a constant 10^n. The numbers 60, 3600, and so on give a different unit, so ok is
// then false.
func powerOfTen(v ssa.Value) (n int, ok bool) {
	k, isConst := v.(*ssa.Const)
	if !isConst || k.Value == nil {
		return 0, false
	}
	value := constant.ToInt(k.Value)
	number, exact := constant.Int64Val(value)
	if value.Kind() != constant.Int || !exact || number < 1 {
		return 0, false
	}
	for ; number%10 == 0; number /= 10 {
		n++
	}
	return n, number == 1
}

// unitOfConstant returns the unit of a constant that sum adds to a number of seconds or milliseconds. A constant such as
// int64(time.Hour) has no unit in the program, but it is too large for a number of seconds: 10^10 seconds are 300 years.
func unitOfConstant(sum *ssa.BinOp, v ssa.Value, other timeUnit) (timeUnit, bool) {
	if sum.Op != token.ADD && sum.Op != token.SUB || other > 3 || !isNanoseconds(v) || other == 3 && v.(*ssa.Const).Int64() < 1e13 {
		return 0, false
	}
	return 9, true
}

// isNanoseconds reports whether v is a constant such as int64(time.Hour), which is too large for a number of seconds.
func isNanoseconds(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && k.Value.Kind() == constant.Int && k.Int64() >= 1e10 && k.Int64()%1e9 == 0
}

// isTimeUnit reports whether v is a constant duration of a millisecond or more, such as time.Hour.
func isTimeUnit(v ssa.Value) bool {
	k, ok := intConst(v)
	return ok && k >= 1e6
}

func (c *checker) reportTimeUnits(fn *ssa.Function, pos token.Pos, why string) {
	c.emit(fn, report.RuleMixedTimeUnits, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"a calculation uses two different units of time", why+", so the result is wrong",
		[]report.Evidence{{Pos: pos, Label: "the units are different here", Kind: report.StepConflict}})
}
