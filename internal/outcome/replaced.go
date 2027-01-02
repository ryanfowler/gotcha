package outcome

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the changes of a variable whose value no condition sees, because the program always replaces the value first:
//
//	t.on = true
//	t.on = false
//	t.run()

// change is an instruction that gives the variable at place a new value: a store, a function of sync/atomic, or a call of a function that
// always does this. object is the struct of the variable, or nil for a package variable.
type change struct {
	at     ssa.Instruction
	place  any
	object ssa.Value
}

// maxReplacing is the number of calls from the change through which isReplaced looks for the next change.
const maxReplacing = 2

// isReplaced reports whether each run that makes the change makes a different change of the same variable soon after it, and runs no code
// between them that can surely see the value.
func (r *Results) isReplaced(c change) bool {
	if known, ok := r.replaced.Load(c.at); ok {
		return known.(bool)
	}
	is := r.searchReplaced(c, maxReplacing)
	r.replaced.Store(c.at, is)
	return is
}

func (r *Results) searchReplaced(c change, depth int) bool {
	is, returns := r.replacedInFunction(c)
	if is || !returns || depth == 0 {
		return is
	}
	// The callers can replace the value after the end of the function.
	calls, known := r.prog.CallsOf(c.at.Parent())
	if !known || len(calls) == 0 {
		return false
	}
	object := func(call ssa.CallInstruction) (ssa.Value, bool) { return nil, c.object == nil }
	if param, ok := c.object.(*ssa.Parameter); ok {
		object = func(call ssa.CallInstruction) (ssa.Value, bool) {
			i := slices.Index(param.Parent().Params, param)
			if args := call.Common().Args; i < len(args) {
				return args[i], true
			}
			return nil, false
		}
	}
	return !slices.ContainsFunc(calls, func(call ssa.CallInstruction) bool {
		made, isCall := call.(*ssa.Call)
		if !isCall {
			return true
		}
		outer, ok := object(call)
		return !ok || !r.searchReplaced(change{made, c.place, outer}, depth-1)
	})
}

// replacedInFunction is isReplaced for the changes in the function of c. returns is true if the function possibly returns before the next
// change, and no code sees the value before that.
func (r *Results) replacedInFunction(c change) (is, returns bool) {
	b := c.at.Block()
	type start struct {
		block *ssa.BasicBlock
		from  int
	}
	seen := make(map[*ssa.BasicBlock]bool)
	for work := []start{{b, slices.Index(b.Instrs, c.at) + 1}}; len(work) > 0; {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		isDone := false
		for _, instr := range at.block.Instrs[at.from:] {
			if isDone = instr == c.at || r.changes(instr, c); isDone {
				is = is || instr != c.at
				break
			}
			if showsValue(instr) {
				return false, false
			}
			if _, isReturn := instr.(*ssa.Return); isReturn {
				returns = true
			}
		}
		for _, succ := range at.block.Succs {
			if !isDone && !seen[succ] {
				seen[succ] = true
				work = append(work, start{succ, 0})
			}
		}
	}
	return is && !returns, returns
}

// changes reports whether instr always changes the variable of c.
func (r *Results) changes(instr ssa.Instruction, c change) bool {
	same := func(object ssa.Value) bool {
		return object == c.object || object != nil && c.object != nil && sameExpression(object, c.object)
	}
	if next, ok := changeOf(instr); ok {
		return next.place == c.place && same(next.object)
	}
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	callee := call.Call.StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 || len(callee.Params) != len(call.Call.Args) {
		return false
	}
	// The first block of a function always runs.
	for _, instr := range callee.Blocks[0].Instrs {
		if next, ok := changeOf(instr); ok && next.place == c.place {
			if param, ok := next.object.(*ssa.Parameter); ok && same(call.Call.Args[slices.Index(callee.Params, param)]) || next.object == nil && c.object == nil {
				return true
			}
		}
		if v, ok := instr.(ssa.Value); showsValue(instr) || ok && loadedPlace(v) == c.place {
			return false
		}
	}
	return false
}

// changeOf returns the change that the instruction itself makes.
func changeOf(instr ssa.Instruction) (c change, ok bool) {
	var addr ssa.Value
	switch x := instr.(type) {
	case *ssa.Store:
		addr = x.Addr
	case *ssa.Call:
		named := engine.CalleeOf(&x.Call)
		if named == nil || named.Pkg() == nil || named.Pkg().Path() != "sync/atomic" || !strings.HasPrefix(named.Name(), "Store") || len(x.Call.Args) == 0 {
			return change{}, false
		}
		addr = x.Call.Args[0]
	default:
		return change{}, false
	}
	switch addr := addr.(type) {
	case *ssa.Global:
		return change{instr, addr, nil}, true
	case *ssa.FieldAddr:
		key, ok := engine.ResolveFieldKey(addr)
		return change{instr, key, addr.X}, ok
	}
	return change{}, false
}

// showsValue reports whether other code possibly runs because of instr, and sees the value of a variable. A function of a different package
// that gets no function and no object with methods of the package cannot read the variable.
func showsValue(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Go, *ssa.Defer, *ssa.RunDefers, *ssa.Send, *ssa.Select:
		return true
	case *ssa.UnOp:
		return x.Op == token.ARROW
	case *ssa.Call:
		if _, ok := x.Call.Value.(*ssa.Builtin); ok {
			return false
		}
		callee := x.Call.StaticCallee()
		if callee == nil || len(callee.Blocks) > 0 {
			return true
		}
		named := engine.CalleeOf(&x.Call)
		return named == nil || named.Pkg() == nil || named.Pkg().Path() == "sync" || named.Pkg().Path() == "time" || slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool {
			list, _ := arg.(*ssa.Slice)
			return engine.FuncValue(engine.Origin(arg)) != nil || givesMethods(arg) || list != nil && slices.ContainsFunc(variadicOf(list), givesMethods)
		})
	}
	return false
}

// calledByLibrary has the methods that functions such as fmt.Println and json.Marshal call if a value of any type has them.
var calledByLibrary = []string{"Error", "Format", "GoString", "GobEncode", "LogValue", "MarshalBinary", "MarshalJSON", "MarshalText", "MarshalXML", "String"}

// givesMethods reports whether v is an interface with an object of the package, and a library that gets it calls a method of the object.
func givesMethods(v ssa.Value) bool {
	boxed, ok := v.(*ssa.MakeInterface)
	if !ok {
		return false
	}
	named, ok := types.Unalias(engine.Deref(boxed.X.Type())).(*types.Named)
	if !ok || boxed.Parent().Pkg == nil || named.Obj().Pkg() != boxed.Parent().Pkg.Pkg {
		return false
	}
	if needed := boxed.Type().Underlying().(*types.Interface); needed.NumMethods() > 0 {
		return true
	}
	methods := boxed.Parent().Prog.MethodSets.MethodSet(boxed.X.Type())
	return slices.ContainsFunc(calledByLibrary, func(name string) bool { return methods.Lookup(named.Obj().Pkg(), name) != nil })
}
