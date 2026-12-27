package outcome

import (
	"go/constant"
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells which answers the functions of package strings can give about a text from outside of the program:
//
//	func split(path string) (bucket, object string) {
//		path = strings.TrimPrefix(path, "/")
//		i := strings.Index(path, "/") // each number from -1
//		if i < 0 {
//			return path, "" // also "", because strings.Index("", "/") is -1
//		}
//		return path[:i], path[i+1:]
//	}

// textIndexes has the functions that give the place of a part in a text, or -1.
var textIndexes = map[string]func(text, part string) int{"strings.Index": strings.Index, "strings.LastIndex": strings.LastIndex}

// textTests has the functions that tell something about a text.
var textTests = map[string]func(text, part string) bool{
	"strings.Contains": strings.Contains, "strings.HasPrefix": strings.HasPrefix, "strings.HasSuffix": strings.HasSuffix,
}

// nameOf returns the name of a function with its package, or "" for nil.
func nameOf(fn *ssa.Function) string {
	if fn == nil {
		return ""
	}
	return fn.String()
}

// textIndex tells if the call of a function of textIndexes can give a number for the tests.
func (s *sources) textIndex(call *ssa.Call, want []test) source {
	if part, ok := s.fixedText(call.Call.Args[1]); ok && part != "" && hasNumber(numbers{{-1, 1 << 40}}, want) && s.outside(call.Call.Args[0]) {
		return give(Possible)
	}
	return give(Unclear)
}

// fixedText returns the constant text of v. A parameter has one if the search knows the call and its argument.
func (s *sources) fixedText(v ssa.Value) (string, bool) {
	if x, isParameter := v.(*ssa.Parameter); isParameter {
		if arg, up, known := s.argument(x); known && arg != nil {
			defer func(before *stack) { s.calls = before }(s.calls)
			s.calls = up
			return s.fixedText(arg)
		}
	}
	return constantString(v)
}

// isAnswer reports whether want permits only one text for v, and cond has the result holds for this text. cond is a question such as
// strings.Contains(v, "/") or strings.Index(v, "/") < 0.
func (s *sources) isAnswer(cond ssa.Value, holds bool, v ssa.Value, want []test) bool {
	i := slices.IndexFunc(want, func(t test) bool { return t.op == token.EQL && t.value != nil && t.value.Kind() == constant.String })
	if i < 0 {
		return false
	}
	text := constant.StringVal(want[i].value)
	cond, holds = engine.PeelNot(cond, holds)
	compare, isCompare := cond.(*ssa.BinOp)
	if isCompare {
		cond = compare.X
	}
	call, ok := cond.(*ssa.Call)
	if !ok || len(call.Call.Args) != 2 || !sameExpression(call.Call.Args[0], v) {
		return false
	}
	part, ok := s.fixedText(call.Call.Args[1])
	if !ok {
		return false
	}
	name := nameOf(call.Call.StaticCallee())
	if isTrue := textTests[name]; isTrue != nil && !isCompare {
		return isTrue(text, part) == holds
	}
	if index := textIndexes[name]; index != nil && isCompare {
		limit, ok := compare.Y.(*ssa.Const)
		return ok && constant.Compare(constant.MakeInt64(int64(index(text, part))), compare.Op, limit.Value) == holds
	}
	return false
}
