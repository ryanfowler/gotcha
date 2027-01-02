package outcome

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file knows the order of the calls in a program. A function that the main function calls one time does its stores one time:
//
//	func main() {
//		s := newStore()
//		s.use()   // no run finds that s.closed is true
//		s.close() // sets s.closed
//	}
//
// For a library, or a function that a goroutine or unknown code calls, there is no such order.

// maxOrdered is the number of ways through the calls to one instruction that the search compares.
const maxOrdered = 16

// runsOnlyAfter reports whether no run of the program does first before second. Both use the variable or the field at place, and only the runs
// count in which they use one object.
func (r *Results) runsOnlyAfter(place any, first, second ssa.Instruction) bool {
	if r.pass.Pkg.Name() != "main" {
		return false
	}
	a, _ := r.waysTo(first)
	b, _ := r.waysTo(second)
	switch {
	case len(a) > 0 && len(b) > 0:
		return every(a, func(a []ssa.Instruction) bool {
			return every(b, func(b []ssa.Instruction) bool {
				if isOnlyAfter(a, b, nil) {
					return true
				}
				x, isKnown := r.objectAt(a)
				y, isOther := r.objectAt(b)
				return isKnown && isOther && (!x.is(y) || isOnlyAfter(a, b, x.made)) && !r.isMoved(place)
			})
		})
	case len(a) > 0:
		return every(a, func(way []ssa.Instruction) bool { return runsOnce(way) && !r.runsBeside(way, second.Parent(), true) })
	case len(b) > 0:
		return every(b, func(way []ssa.Instruction) bool { return runsOnce(way) && !r.runsBeside(way, first.Parent(), false) })
	}
	return false
}

// runsOnce reports whether each call of the way from the main function runs one time, in the goroutine of the main function.
func runsOnce(way []ssa.Instruction) bool {
	return every(way, func(at ssa.Instruction) bool { return !isStart(at) && !isInLoop(at.Block()) })
}

func isStart(at ssa.Instruction) bool {
	_, ok := at.(*ssa.Go)
	return ok
}

// runsBeside reports whether the program possibly runs fn after the last instruction of the way from the main function, or before it. The
// search does not know each call of fn, as for a function value:
//
//	each(s.use) // no code after this call has the function
//	s.close()
func (r *Results) runsBeside(way []ssa.Instruction, fn *ssa.Function, after bool) bool {
	runners := r.runnersOf(fn, after)
	if runners == nil {
		return true
	}
	for _, at := range way {
		_, atEnd := at.(*ssa.Defer)
		if engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			if !ok || instr == at {
				return false
			}
			_, isDeferred := call.(*ssa.Defer)
			isBeside := isDeferred || comesBefore(at, instr)
			if atEnd {
				isBeside = isDeferred || !after
			} else if !after {
				isBeside = !isDeferred && comesBefore(instr, at)
			}
			return isBeside && r.possiblyRuns(call.Common(), runners)
		}) {
			return true
		}
	}
	return false
}

// runnersOf returns fn and the functions of the package that possibly run it. It is nil if other code can also run fn, at a time that the
// package does not show: a goroutine, the start of the program, or a different package that gets the function or an object with the method.
// If later is false, a call that gives the function to such code counts as a run of it: the code cannot run it before.
func (r *Results) runnersOf(fn *ssa.Function, later bool) map[*ssa.Function]bool {
	type key struct {
		fn    *ssa.Function
		later bool
	}
	question := key{engine.Declared(fn), later}
	if known, ok := r.runners.Load(question); ok {
		return known.(map[*ssa.Function]bool)
	}
	runners := r.withCallers([]*ssa.Function{question.fn})
	for _, user := range r.prog.Funcs {
		if user.Name() == "init" && runners[user] || engine.AnyInstr(user, func(instr ssa.Instruction) bool { return r.losesOrder(instr, runners, later) }) {
			runners = nil
			break
		}
	}
	r.runners.Store(question, runners)
	return runners
}

// losesOrder reports whether instr gives one of the functions to code that runs it at an unknown time; see runnersOf.
func (r *Results) losesOrder(instr ssa.Instruction, runners map[*ssa.Function]bool, later bool) bool {
	own := r.pass.Pkg
	isRunner := func(v ssa.Value) bool {
		fn := engine.FuncValue(v)
		return fn != nil && runners[engine.Declared(engine.MethodOf(fn))]
	}
	switch x := instr.(type) {
	case *ssa.Go:
		return later && r.possiblyRuns(&x.Call, runners)
	case ssa.CallInstruction:
		callee := engine.CalleeOf(x.Common())
		return later && callee != nil && callee.Pkg() != own && slices.ContainsFunc(x.Common().Args, isRunner)
	case *ssa.Store:
		field, ok := x.Addr.(*ssa.FieldAddr)
		if !ok || !isRunner(x.Val) {
			return false
		}
		named, ok := types.Unalias(engine.Deref(field.X.Type())).(*types.Named)
		return ok && named.Obj().Pkg() != own
	case *ssa.MakeInterface:
		if named, ok := types.Unalias(x.Type()).(*types.Named); ok && named.Obj().Pkg() == own {
			return false
		}
		methods := x.Type().Underlying().(*types.Interface)
		for fn := range runners {
			if obj, ok := fn.Object().(*types.Func); ok && obj.Signature().Recv() != nil && (methods.NumMethods() == 0 || hasMethod(methods, obj.Name())) &&
				hasMethodOf(x.X.Type(), obj) {
				return true
			}
		}
	}
	return false
}

func hasMethod(iface *types.Interface, name string) bool {
	for method := range iface.Methods() {
		if method.Name() == name {
			return true
		}
	}
	return false
}

// hasMethodOf reports whether t has the method, also if a part of t gives it.
func hasMethodOf(t types.Type, method *types.Func) bool {
	found, _, _ := types.LookupFieldOrMethod(t, true, method.Pkg(), method.Name())
	return found == method
}

// isOnlyAfter is runsOnlyAfter for two ways from the main function. If the ways use one object, made has the way to the instruction that makes
// it. In a loop, this instruction makes a new object each time.
func isOnlyAfter(a, b, made []ssa.Instruction) bool {
	for i := range min(len(a), len(b)) {
		if len(made) > i && a[i] == b[i] && a[i] == made[i] {
			continue // one run of this call makes the object, and uses it
		}
		isNew := func(at ssa.Instruction) bool { return len(made) > i && at == made[i] }
		if a[i] == b[i] {
			if engine.Reaches(a[i], a[i], isNew, nil) {
				return false
			}
			made = nil // the function of the next call does not make the object
			continue
		}
		if slices.ContainsFunc(a[i:], isStart) || slices.ContainsFunc(b[i:], isStart) {
			return false // two goroutines
		}
		_, isDeferred := a[i].(*ssa.Defer)
		_, isLast := b[i].(*ssa.Defer)
		if isDeferred || isLast {
			return isDeferred && !isLast // a deferred call runs at the end
		}
		return !engine.Reaches(a[i], b[i], isNew, nil)
	}
	return true // the same instruction
}

// waysTo returns the calls from the main function that lead to instr, with instr as the last element. known is false if other code possibly
// runs instr.
func (r *Results) waysTo(instr ssa.Instruction) (ways [][]ssa.Instruction, known bool) {
	if ways, ok := r.ordered.Load(instr); ok {
		return ways.([][]ssa.Instruction), ways.([][]ssa.Instruction) != nil
	}
	var add func(way []ssa.Instruction) bool
	add = func(way []ssa.Instruction) bool {
		fn := way[0].Parent()
		if len(way) > maxStack {
			return false
		}
		if isMain(fn) {
			ways = append(ways, way)
			return len(ways) <= maxOrdered
		}
		if r.prog.IsUnused(fn) {
			return true
		}
		calls, known := r.prog.CallsInMain(fn)
		return known && every(calls, func(call ssa.CallInstruction) bool {
			return !slices.Contains(way, ssa.Instruction(call)) && add(append([]ssa.Instruction{call}, way...))
		})
	}
	if !add([]ssa.Instruction{instr}) {
		ways = nil
	}
	r.ordered.Store(instr, ways)
	return ways, ways != nil
}

func isMain(fn *ssa.Function) bool {
	return fn.Name() == "main" && fn.Parent() == nil && fn.Signature.Recv() == nil
}

func isInLoop(b *ssa.BasicBlock) bool {
	return slices.ContainsFunc(b.Succs, func(next *ssa.BasicBlock) bool { return leadsTo(next, b) })
}
