package security

import (
	"cmp"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// namesNumberCheck matches the names of functions that can refuse a number, or replace it.
var namesNumberCheck = inspect.NameWords{Contains: inspect.Words("valid check verify normal sanit clamp")}

// zeroDivisor returns the call that reads the number of a request, if x divides an integer by this number and the code does
// not compare the number before. For the number 0, and for a text that is no number if the code ignores the error, such a
// division panics:
//
//	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
//	pages := total / limit
func zeroDivisor(x *ssa.BinOp) *ssa.Call {
	basic, ok := x.Type().Underlying().(*types.Basic)
	if !ok || x.Op != token.QUO && x.Op != token.REM || basic.Info()&types.IsInteger == 0 {
		return nil
	}
	return requestNumberIn(x.Y, x, 0)
}

// requestNumberIn returns the call that reads the number v of a request, if v is this number without a change and the code
// does not examine it before at.
func requestNumberIn(v ssa.Value, at ssa.Instruction, depth int) *ssa.Call {
	v = engine.Origin(v)
	if depth == inspect.MaxTextSteps || examinesNumber(v, at, 0) {
		return nil
	}
	switch x := v.(type) {
	case *ssa.Convert:
		return requestNumberIn(x.X, at, depth+1)
	case *ssa.Phi: // a constant if the request has no such parameter
		for _, edge := range x.Edges {
			if _, loops := edge.(*ssa.Phi); !loops {
				if number := requestNumberIn(edge, at, depth+1); number != nil {
					return number
				}
			}
		}
	case *ssa.Extract:
		read, ok := x.Tuple.(*ssa.Call)
		if !ok || x.Index != 0 {
			return nil
		}
		callee := engine.CalleeOf(&read.Call)
		if givesNumber.HasFunc(callee) || parsesNumber.HasFunc(callee) && isRequestText(read.Call.Args[0], read, nil) {
			return read
		}
	case *ssa.Call: // c.QueryInt("limit") of fiber
		if givesNumber.HasFunc(engine.CalleeOf(&x.Call)) {
			return x
		}
	}
	return nil
}

// examinesNumber reports whether the code compares the number v before at, or gives it to a function that possibly does so.
func examinesNumber(v ssa.Value, at ssa.Instruction, depth int) bool {
	if depth == inspect.MaxTextSteps || v.Referrers() == nil {
		return false
	}
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		if ref == at || !canPrecede(ref, at) {
			return false
		}
		switch x := ref.(type) {
		case *ssa.BinOp:
			switch x.Op {
			case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
				return true
			case token.SUB: // if limit-1 < 0
				return inspect.IsConst(x.Y) && examinesNumber(x, at, depth+1)
			}
		case *ssa.Lookup: // a map of the permitted numbers
			return x.Index == v
		case *ssa.Convert, *ssa.ChangeType:
			return examinesNumber(x.(ssa.Value), at, depth+1)
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			return callee == nil || namesNumberCheck.Matches(callee.Name()) || onlyExamines(callee.Signature())
		case *ssa.Store: // page.Limit = limit, and then page.validate()
			return !storesArgument(x) && isUsedBefore(x.Addr, at)
		}
		return false
	})
}

// onlyExamines reports whether the results of a function tell only if its arguments are correct.
func onlyExamines(sig *types.Signature) bool {
	results := sig.Results()
	for i := range results.Len() {
		if basic, ok := results.At(i).Type().Underlying().(*types.Basic); !inspect.IsError(results.At(i).Type()) && !(ok && basic.Kind() == types.Bool) {
			return false
		}
	}
	return results.Len() > 0
}

// storesArgument reports whether store only writes an argument of a variadic call.
func storesArgument(store *ssa.Store) bool {
	return inspect.VariadicCall(store) != nil
}

// isUsedBefore reports whether a function possibly gets the variable or the struct with the address addr before at.
func isUsedBefore(addr ssa.Value, at ssa.Instruction) bool {
	if field, ok := addr.(*ssa.FieldAddr); ok {
		addr = field.X
	}
	variable, ok := addr.(*ssa.Alloc)
	return !ok || slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch ref.(type) {
		case *ssa.Call, *ssa.MakeClosure:
			return canPrecede(ref, at)
		}
		return false
	})
}

// numberKey returns the name of the parameter whose number read gives, or words for it if the name is not constant.
func numberKey(read *ssa.Call) string {
	if key := inspect.ConstantKey(read); key != "" { // c.QueryInt("limit")
		return key
	}
	flow := sizeTextFlow
	if text, ok := flow.source(read.Call.Args[0], 0).(*ssa.Call); ok {
		return cmp.Or(inspect.ConstantKey(text), "a parameter")
	}
	return "a parameter"
}
