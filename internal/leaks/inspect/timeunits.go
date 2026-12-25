package inspect

import (
	"fmt"
	"go/constant"
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// A TimeUnit is the number of decimal places of a number of seconds: 0 for seconds, 3 for milliseconds, and 9 for
// nanoseconds.
type TimeUnit int

func (u TimeUnit) String() string {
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
var unitOfMethod = map[string]TimeUnit{
	"(time.Time).Unix":             0,
	"(time.Time).UnixMilli":        3,
	"(time.Time).UnixMicro":        6,
	"(time.Time).UnixNano":         9,
	"(time.Duration).Seconds":      0,
	"(time.Duration).Milliseconds": 3,
	"(time.Duration).Microseconds": 6,
	"(time.Duration).Nanoseconds":  9,
}

// CookieTypes has the types with a field MaxAge, which is a number of seconds.
var CookieTypes = []string{"net/http.Cookie", "github.com/gorilla/sessions.Options", "github.com/gin-contrib/sessions.Options"}

// UnitOf returns the unit of the number v, if v comes from a time or a duration.
func UnitOf(v ssa.Value, depth int) (unit TimeUnit, ok bool) {
	if depth > 10 {
		return 0, false
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.Call:
		if callee := engine.CalleeOf(&x.Call); callee != nil {
			unit, ok = unitOfMethod[callee.FullName()]
		}
		return unit, ok
	case *ssa.Convert:
		return UnitOf(x.X, depth+1)
	case *ssa.BinOp:
		switch x.Op {
		case token.ADD, token.SUB:
			if unit, ok := UnitOf(x.X, depth+1); ok {
				return unit, true
			}
			return UnitOf(x.Y, depth+1)
		case token.MUL, token.QUO:
			unit, ok := UnitOf(x.X, depth+1)
			factor := x.Y
			if !ok && x.Op == token.MUL {
				unit, ok = UnitOf(x.Y, depth+1)
				factor = x.X
			}
			places, power := powerOfTen(factor)
			if x.Op == token.QUO {
				places = -places
			}
			return unit + TimeUnit(places), ok && power
		}
	}
	return 0, false
}

// UnitOfNumber returns the unit of a number that a function or a field gets. A duration that the code only converts is a
// number of nanoseconds.
func UnitOfNumber(v ssa.Value) (TimeUnit, bool) {
	if unit, ok := UnitOf(v, 0); ok {
		return unit, true
	}
	if IsNanoseconds(v) {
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

// IsNanoseconds reports whether v is a constant such as int64(time.Hour), which is too large for a number of seconds.
func IsNanoseconds(v ssa.Value) bool {
	k, ok := v.(*ssa.Const)
	return ok && k.Value != nil && k.Value.Kind() == constant.Int && k.Int64() >= 1e10 && k.Int64()%1e9 == 0
}

// isTimeUnit reports whether v is a constant duration of a millisecond or more, such as time.Hour.
func isTimeUnit(v ssa.Value) bool {
	k, ok := IntConst(v)
	return ok && k >= 1e6
}
