package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// This file is about a call that cannot succeed, because its function refuses one of the arguments in each run:
//
//	in.Close()
//	copyFrom(in)
//
//	func copyFrom(in *os.File) error {
//		f, err := os.Create("copy")
//		...
//		data, err := io.ReadAll(in)
//		if err == nil {
//			return save(data) // no run gets here
//		}
//
// A function refuses a text that it cannot read, an empty name, and a file or a connection that is nil or closed. The search follows a
// parameter to the callers of its function.

// nameParams are the functions of the standard library that always fail for an empty name, with the index of the parameter for the name.
var nameParams = map[string]int{
	"io/ioutil.ReadDir":   0,
	"io/ioutil.ReadFile":  0,
	"io/ioutil.WriteFile": 0,
	"net.Dial":            1,
	"net.DialTimeout":     1,
	"net/http.Get":        0,
	"net/http.Head":       0,
	"net/http.Post":       0,
	"net/http.PostForm":   0,
	"os.Chdir":            0,
	"os.Create":           0,
	"os.Lstat":            0,
	"os.Mkdir":            0,
	"os.MkdirAll":         0,
	"os.Open":             0,
	"os.OpenFile":         0,
	"os.OpenRoot":         0,
	"os.ReadDir":          0,
	"os.ReadFile":         0,
	"os.Remove":           0,
	"os.Stat":             0,
	"os.WriteFile":        0,
}

// permitsCall tells if the condition can have the result holds in a run of the chain c. The answer is Possible if this does not need the success
// of a call whose arguments the chain shows.
func (r *Results) permitsCall(c chain, cond ssa.Value, holds bool) Possibility {
	cond, holds = engine.PeelNot(cond, holds)
	test, ok := errorTestOf(cond)
	if !ok || !test.isNil || holds != (test.op == token.EQL) {
		return Possible
	}
	if call := callOf(engine.LastValue(test.err)); call != nil {
		return r.acceptsArguments(c, call, 0)
	}
	return Possible
}

// acceptsArguments tells if the call can succeed with its arguments in a run of the chain c. It is Impossible if the call gives an error, or
// panics, in each such run. depth is the number of functions around the call into which this search went.
func (r *Results) acceptsArguments(c chain, call ssa.CallInstruction, depth int) Possibility {
	common := call.Common()
	unusable := func(v ssa.Value) bool {
		from := c.sourceOf(v, call)
		return from.isClosed || engine.IsNilConst(from.v) && isFileOrConn(from.v.Type())
	}
	if !givesError(common.Signature()) {
		return Possible
	}
	if common.IsInvoke() {
		if unusable(common.Value) {
			return Impossible
		}
		return Possible
	}
	fn := common.StaticCallee()
	if fn == nil {
		return Possible
	}
	if !fromStandard(fn) {
		if len(fn.Blocks) == 0 || depth >= maxExactDepth {
			return Possible
		}
		return r.acceptsInside(c, call, fn, depth+1)
	}
	sourceOf := func(v ssa.Value) ssa.Value { return c.sourceOf(v, call).v }
	args := make([]ssa.Value, len(common.Args))
	for i, arg := range common.Args {
		args[i] = sourceOf(arg)
	}
	if always := r.failures.alwaysOf(fn); always != nil && slices.ContainsFunc(always.Nils, func(i int) bool { return i < len(args) && engine.IsNilConst(args[i]) }) {
		return Impossible
	}
	users := common.Args
	if named := fn.Object(); named == nil || !slices.Contains([]string{"fmt", "io", "io/ioutil"}, named.Pkg().Path()) {
		if users = nil; fn.Signature.Recv() != nil {
			users = common.Args[:1] // other functions possibly only keep the file
		}
	}
	if slices.ContainsFunc(users, unusable) {
		return Impossible
	}
	return acceptsText(fn, args, sourceOf)
}

// acceptsInside is acceptsArguments for a call of the function fn, whose code is known.
func (r *Results) acceptsInside(c chain, call ssa.CallInstruction, fn *ssa.Function, depth int) Possibility {
	if slices.Contains(c.in, fn) || !slices.ContainsFunc(call.Common().Args, func(arg ssa.Value) bool {
		from := c.sourceOf(arg, call)
		k, isConst := from.v.(*ssa.Const)
		return from.isClosed || isConst && (k.IsNil() || isText(k))
	}) {
		return Possible // the arguments tell nothing
	}
	inner := chain{calls: append(slices.Clip(c.calls), call), in: append(slices.Clip(c.in), fn)}
	failing, doubtful := make(map[*ssa.CallCommon]bool), make(map[*ssa.CallCommon]bool) // doubtful also has the calls of failing
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok {
				switch r.acceptsArguments(inner, call, depth) {
				case Impossible:
					failing[&call.Call], doubtful[&call.Call] = true, true
				case Unclear:
					doubtful[&call.Call] = true
				}
			}
		}
	}
	needsOne := func(refused map[*ssa.CallCommon]bool) bool {
		w := r.failures.ask()
		w.refused = refused
		return len(refused) > 0 && !w.findSuccess(fn, func(facts.FailureNeed) bool { return true })
	}
	switch {
	case needsOne(failing):
		return Impossible
	case len(doubtful) > len(failing) && needsOne(doubtful):
		return Unclear
	}
	return Possible
}

func isText(k *ssa.Const) bool { return k.Value != nil && k.Value.Kind() == constant.String }

// origin is the source of an argument.
type origin struct {
	v        ssa.Value
	isClosed bool // the program closes the file or the connection before the call
}

// sourceOf returns the source of v, a value that the instruction at uses, in a run of the chain c.
func (c chain) sourceOf(v ssa.Value, at ssa.Instruction) origin {
	for range maxDepth {
		switch x := engine.Origin(v).(type) {
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeInterface:
			v = x.X
			continue
		case *ssa.Parameter:
			if isClosedBefore(x, at) {
				return origin{x, true}
			}
			arg, call := c.given(x)
			if arg == nil {
				return origin{x, false}
			}
			v, at = arg, call
		default:
			return origin{x, isClosedBefore(x, at)}
		}
	}
	return origin{v, false}
}

// isClosedBefore reports whether each run to the instruction at closes the file or the connection v first.
func isClosedBefore(v ssa.Value, at ssa.Instruction) bool {
	if !isFileOrConn(v.Type()) {
		return false
	}
	for b := at.Block(); b != nil; b = b.Idom() {
		for _, instr := range b.Instrs {
			if instr == at {
				break
			}
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			var object ssa.Value
			if call.Call.IsInvoke() && call.Call.Method.Name() == "Close" {
				object = call.Call.Value
			} else if fn := call.Call.StaticCallee(); fn != nil && fn.Name() == "Close" && fn.Signature.Recv() != nil && len(call.Call.Args) == 1 {
				object = call.Call.Args[0]
			}
			if object != nil && engine.Origin(object) == v {
				return true
			}
		}
	}
	return false
}

// isFileOrConn reports whether t is a type of the package os or net with the method Close, as *os.File or net.Conn. All its methods that give
// an error fail for nil and after Close.
func isFileOrConn(t types.Type) bool {
	name, ok := types.Unalias(engine.Deref(t)).(*types.Named)
	if !ok || name.Obj().Pkg() == nil || !slices.Contains([]string{"os", "net"}, name.Obj().Pkg().Path()) {
		return false
	}
	method, _, _ := types.LookupFieldOrMethod(t, false, name.Obj().Pkg(), "Close")
	_, ok = method.(*types.Func)
	return ok
}
