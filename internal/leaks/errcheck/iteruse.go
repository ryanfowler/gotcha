package errcheck

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// This file tells what a function does with the values that a loop gets from an iterator. A part of the values is a defect only if the
// function uses them for more than a message:
//
//	for rows.Next() {
//		rows.Scan(&key)
//		keys = append(keys, key)
//	}
//	log.Printf("removes %v", keys) // onlyLogged
//	return keys, nil               // used

type loopUse int

const (
	unclearUse loopUse = iota
	forEffect          // no use, but the code possibly runs the query for its effect, such as INSERT with RETURNING
	onlyLogged         // or not used at all
	used               // surely for a result without an error, for an object of the caller, or for work outside of the program
)

// useSearch follows each value of a loop, and each branch that depends on one.
type useSearch struct {
	c       *inspect.Checker
	it      iteration
	success *ssa.Return // the statement for the answer used, or nil
	seen    map[ssa.Value]bool
	used    bool
	unclear bool
}

// useOf returns the use of the values in a run that ends at success, which gives no error. It is nil if only onlyLogged is of interest.
func (it iteration) useOf(c *inspect.Checker, fn *ssa.Function, success *ssa.Return) loopUse {
	s := &useSearch{c: c, it: it, success: success, seen: make(map[ssa.Value]bool)}
	reads := false
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, isCall := instr.(*ssa.Call)
		isOwn := isCall && it.isOwnCall(&call.Call)
		switch {
		case instr == it.next:
		case it.body[instr.Block()]:
			if isOwn { // Scan changes the variables that it gets
				reads = reads || !slices.Contains([]string{"Close", it.check}, engine.CalleeOf(&call.Call).Name())
				for _, arg := range inspect.ArgsOf(&call.Call) {
					if _, ok := engine.ObjectRoot(arg).(*ssa.Alloc); ok {
						s.followObject(arg)
					}
				}
			}
			s.runs(instr)
		case isOwn && engine.CalleeOf(&call.Call).Name() != "Close" && engine.MayPrecede(it.next, call, it.from):
			s.unclear = true // a method such as Count
		}
		return false
	})
	switch {
	case s.used:
		return used
	case s.unclear:
		return unclearUse
	case !reads || failingRows.HasFunc(engine.CalleeOf(&it.next.Call)) && !it.onlySelects():
		return forEffect
	}
	return onlyLogged
}

// onlySelects reports whether the text of the query is surely one SELECT statement.
func (it iteration) onlySelects() bool {
	return slices.ContainsFunc(it.from.Call.Args, func(arg ssa.Value) bool {
		if text, ok := inspect.StringConst(arg); ok {
			return startsWithSelect(strings.TrimSuffix(strings.TrimSpace(text), ";"))
		}
		return isSelect(arg, make(map[ssa.Value]bool))
	})
}

// isSelect reports whether the text v starts with SELECT, and no constant part of it can start a second statement:
//
//	query := "SELECT name FROM users WHERE id IN ("
//	for i := range ids {
//		query += fmt.Sprintf("$%d,", i+1)
//	}
func isSelect(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	seen[v] = true
	if text, ok := inspect.StringConst(v); ok {
		return startsWithSelect(text)
	}
	switch x := v.(type) {
	case *ssa.BinOp:
		text, _ := inspect.StringConst(x.Y)
		return isSelect(x.X, seen) && !strings.Contains(text, ";")
	case *ssa.Slice:
		return x.Low == nil && isSelect(x.X, seen)
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return !isSelect(edge, seen) })
	case *ssa.Call:
		return engine.SSAFuncIs(x.Call.StaticCallee(), "fmt.Sprintf") && isSelect(x.Call.Args[0], seen)
	}
	return false
}

// startsWithSelect reports whether text starts with SELECT, and has no semicolon.
func startsWithSelect(text string) bool {
	return strings.EqualFold(inspect.FirstWord(strings.TrimSpace(text)), "SELECT") && !strings.Contains(text, ";")
}

// follow examines the instructions that use v, which depends on the loop.
func (s *useSearch) follow(v ssa.Value) {
	if s.seen[v] || v.Referrers() == nil {
		return
	}
	s.seen[v] = true
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.If:
			s.followBranch(x)
			continue
		case *ssa.Return:
			s.returns(x, func(result ssa.Value) bool { return result == v })
		case *ssa.Store:
			if ret := setsResult(x); ret != nil && x.Val == v {
				s.returns(ret, func(result ssa.Value) bool { return isLoadOf(result, x.Addr) })
			}
		case *ssa.Call:
			s.used = s.used || s.isBeforeSuccess(x) && !s.it.isOwnCall(&x.Call) && (repliesToClient(&x.Call) || givesError(x.Parent()) && worksOutside(s.c, x))
		}
		s.runs(ref)
	}
}

// returns examines the results of ret for which depends is true: they depend on the loop.
func (s *useSearch) returns(ret *ssa.Return, depends func(result ssa.Value) bool) {
	for i, result := range ret.Results {
		s.used = s.used || ret == s.success && depends(result) && !inspect.IsError(result.Type()) && !engine.ChangesReturned(ret, i)
	}
}

// isBeforeSuccess reports whether a run can get from instr to the statement for the answer used.
func (s *useSearch) isBeforeSuccess(instr ssa.Instruction) bool {
	return s.success != nil && engine.MayPrecede(instr, s.success, nil)
}

// isLoadOf reports whether v is the value of the variable at address.
func isLoadOf(v, address ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	return ok && load.Op == token.MUL && load.X == address
}

// setsResult returns the return statement that store sets a result for, or nil. SSA keeps the results of a function with a defer statement
// in variables, and all return statements use the same ones.
func setsResult(store *ssa.Store) *ssa.Return {
	b := store.Block()
	ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
	if ok && slices.ContainsFunc(ret.Results, func(result ssa.Value) bool {
		return isLoadOf(result, store.Addr) && result.(*ssa.UnOp).Block() == b
	}) {
		return ret
	}
	return nil
}

// followObject follows the object that address is in.
func (s *useSearch) followObject(address ssa.Value) {
	switch root := engine.ObjectRoot(address).(type) {
	case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice:
		s.follow(root)
	default:
		s.unclear = true
	}
}

// puts examines instr, which puts v into the object that address is in. If this is an object of the caller, or a package variable, then the
// values are used if they are a part of a collection:
//
//	c.entries = entries
//
// A number or a time can be the place from which the next call continues, so a part of the values is then possibly no defect.
func (s *useSearch) puts(instr ssa.Instruction, v, address ssa.Value, collection types.Type) {
	switch engine.ObjectRoot(address).(type) {
	case *ssa.Parameter, *ssa.Global:
		switch collection.Underlying().(type) {
		case *types.Map, *types.Slice:
			if s.isBeforeSuccess(instr) && (s.it.body[instr.Block()] || s.seen[v]) {
				s.used = true
				return
			}
		}
	}
	s.followObject(address)
}

// runs examines an instruction that uses a value of the loop, or that runs only for some of them.
func (s *useSearch) runs(instr ssa.Instruction) {
	switch x := instr.(type) {
	case *ssa.If, *ssa.Jump, *ssa.DebugRef:
	case *ssa.Store:
		if setsResult(x) != nil {
			s.unclear = true // see returns and decides
			return
		}
		s.puts(x, x.Val, x.Addr, x.Val.Type())
	case *ssa.MapUpdate:
		s.puts(x, x.Value, x.Map, x.Map.Type())
	case *ssa.Call:
		if x == s.it.next { // the end of the loop is not a value
			return
		}
		if !s.it.isOwnCall(&x.Call) && !onlyComputes(&x.Call) && !writesLog(s.c, x) {
			s.unclear = true
			return
		}
		s.follow(x)
	case *ssa.MakeClosure, *ssa.Select:
		s.unclear = true
	case *ssa.UnOp:
		s.unclear = s.unclear || x.Op == token.ARROW
		s.follow(x)
	case ssa.Value:
		s.follow(x)
	default:
		s.unclear = true
	}
}

// followBranch examines the code that runs only after one side of a branch, and the values that depend on the side.
func (s *useSearch) followBranch(branch *ssa.If) {
	from := branch.Block()
	depends := func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(from.Succs, func(side *ssa.BasicBlock) bool { return len(side.Preds) == 1 && side.Dominates(b) })
	}
	for _, b := range from.Parent().Blocks {
		inside := depends(b)
		if !inside && !slices.ContainsFunc(b.Preds, func(pred *ssa.BasicBlock) bool { return pred == from || depends(pred) }) {
			continue
		}
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && s.success != nil {
			s.used = s.used || s.decides(branch, ret)
		}
		if inside && s.success != nil && b.Dominates(s.success.Block()) {
			s.unclear = true // the other side can give an equal result, see decides
			continue
		}
		for _, instr := range b.Instrs {
			if phi, isPhi := instr.(*ssa.Phi); isPhi && !isSame(phi.Edges) || !isPhi && inside {
				s.runs(instr)
			}
		}
	}
}

// decides reports whether the result of the function depends on the branch, which leads to ret: the function gives a different constant
// without an error at a statement that only the other side leads to, and one of both statements is success.
//
//	if name == wanted {
//		return true, nil
//	}
func (s *useSearch) decides(branch *ssa.If, ret *ssa.Return) bool {
	differs := func(other *ssa.Return) bool {
		onOneSide := slices.ContainsFunc(branch.Block().Succs, func(side *ssa.BasicBlock) bool {
			return len(side.Preds) == 1 && side.Dominates(ret.Block()) && side.Dominates(other.Block())
		})
		if onOneSide || !engine.MayPrecede(branch, other, s.it.from) {
			return false
		}
		for i := range ret.Results {
			x, isConst := engine.ReturnedValue(ret, i).(*ssa.Const)
			y, isConst2 := engine.ReturnedValue(other, i).(*ssa.Const)
			if isConst && isConst2 && x.String() != y.String() && !engine.ChangesReturned(ret, i) && !engine.ChangesReturned(other, i) {
				return hidesError(ret) && hidesError(other)
			}
		}
		return false
	}
	if ret != s.success {
		return differs(s.success)
	}
	return slices.ContainsFunc(ret.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		other, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && b != ret.Parent().Recover && differs(other)
	})
}

// isSame reports whether all values are the same one, or equal constants.
func isSame(values []ssa.Value) bool {
	return !slices.ContainsFunc(values, func(v ssa.Value) bool {
		x, isConst := v.(*ssa.Const)
		first, isConst2 := values[0].(*ssa.Const)
		return v != values[0] && !(isConst && isConst2 && x.String() == first.String())
	})
}

// repliesToClient reports whether the call gets the writer for the response to a client of a server.
func repliesToClient(call *ssa.CallCommon) bool {
	isWriter := func(v ssa.Value) bool { return engine.TypeIs(v.Type(), "net/http.ResponseWriter") }
	return isWriter(call.Value) || slices.ContainsFunc(call.Args, isWriter)
}

// givesError reports whether the last result of fn is an error.
func givesError(fn *ssa.Function) bool {
	results := fn.Signature.Results()
	return results.Len() > 0 && inspect.IsError(results.At(results.Len()-1).Type())
}

// hidesError reports whether ret surely tells the caller nothing about an error: it gives nil for the error, or the function gives no error.
func hidesError(ret *ssa.Return) bool {
	return !givesError(ret.Parent()) || returnsNil(ret, len(ret.Results)-1)
}

// worksOutside reports whether the call does work outside of the program with its arguments, such as a change of a database: it can fail for
// a reason outside of the program, and the code uses no other result than the error.
func worksOutside(c *inspect.Checker, call *ssa.Call) bool {
	return c.Outcomes().CanFail(&call.Call) && !slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
		result, ok := ref.(*ssa.Extract)
		return ok && !inspect.IsError(result.Type()) && len(*result.Referrers()) > 0
	})
}

// writesLog reports whether the call only writes a message to a log. A function of the module can do more, although its name tells of a log.
func writesLog(c *inspect.Checker, call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	return callee != nil && call.Call.Signature().Results().Len() == 0 && !inspect.InKnownModule(c.Pass, callee.Pkg()) && inspect.IsLogCall(call)
}
