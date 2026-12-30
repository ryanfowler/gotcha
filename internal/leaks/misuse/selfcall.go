package misuse

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// maxStillCalls is the largest number of calls that isStill follows.
const maxStillCalls = 3

// checkSelfCalls reports the functions that call themselves again without end. Usually the author wanted the method of an
// embedded value with the same name:
//
//	func (s *store) Update(id string) error { return s.Update(id) }
//
// There are two proofs. Each run of the function gets to such a call, so the arguments do not matter. Or the call has the same
// arguments, and nothing changes before it, so the next call takes the same way.
func checkSelfCalls(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
		if call.Call.StaticCallee() == nil || c.Prog.SoleCallee(call) != fn || isMark(fn) || endsInPanic(call.Block()) {
			return
		}
		var open *outcome.Open
		if before := blocksBefore(call); !neverReturns(call, before) {
			found := repeats(call, before)
			if found {
				open, found = c.Outcomes().WayTo(nil, call, nil, nil)
			}
			if !found {
				return
			}
		}
		name := fn.Name()
		f := c.Emit(fn, report.RuleEndlessMarshal, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			name+" calls itself without end",
			"this calls "+name+" again, and the new call gets to the same place, until the stack overflows; call the function that has to do the work, for example the method of an embedded value",
			[]report.Evidence{{Pos: call.Pos(), Label: "this calls " + name + " again", Kind: report.StepConflict}})
		switch {
		case f == nil:
		case open != nil:
			f.Confirm(outcome.Doubt(c.Pass.Fset, open))
		default:
			f.Confirm()
		}
	})
}

// isMark reports whether fn does nothing but call itself, and has no receiver, argument, or result. No code calls such a function: its
// address is a mark, for example in the stack of a profile.
//
//	func _GC() { _GC() }
func isMark(fn *ssa.Function) bool {
	return len(fn.Params) == 0 && fn.Signature.Results().Len() == 0 && len(fn.Blocks) == 1 && len(fn.Blocks[0].Instrs) == 2
}

// neverReturns reports whether each run of the function gets to call, and nothing before it can wait. A function that waits and
// then calls itself is a loop that possibly runs for years:
//
//	func poll() { update(); time.Sleep(time.Minute); poll() }
func neverReturns(call *ssa.Call, before []*ssa.BasicBlock) bool {
	for _, b := range before {
		if b != call.Block() && slices.ContainsFunc(b.Succs, func(next *ssa.BasicBlock) bool { return !slices.Contains(before, next) }) {
			return false
		}
	}
	return isStillBefore(call, before, false)
}

// repeats reports whether the function gives its own arguments to call, and does nothing before that changes the way of the next
// run.
func repeats(call *ssa.Call, before []*ssa.BasicBlock) bool {
	for i, arg := range call.Call.Args {
		if load, ok := arg.(*ssa.UnOp); ok && load.Op == token.MUL {
			arg, _ = engine.SoleValueAt(load)
		}
		if arg == nil || engine.Origin(arg) != call.Parent().Params[i] {
			return false
		}
	}
	return isStillBefore(call, before, true)
}

// blocksBefore returns the block of call and all blocks from which a run can get to it.
func blocksBefore(call *ssa.Call) []*ssa.BasicBlock {
	before := []*ssa.BasicBlock{call.Block()}
	for i := 0; i < len(before); i++ {
		for _, pred := range before[i].Preds {
			if !slices.Contains(before, pred) {
				before = append(before, pred)
			}
		}
	}
	return before
}

// isStillBefore reports whether isStill is true for each instruction that can run before call.
func isStillBefore(call *ssa.Call, before []*ssa.BasicBlock, sameWay bool) bool {
	for _, b := range before {
		for _, instr := range b.Instrs {
			if instr == call {
				break
			}
			if !isStill(instr, sameWay, 0) {
				return false
			}
		}
	}
	return true
}

// isStill reports whether instr surely does not wait. If sameWay is true, it also gives the same result in each run, and
// changes nothing that a later run can see.
func isStill(instr ssa.Instruction, sameWay bool, depth int) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		return x.Op != token.ARROW
	case *ssa.Send, *ssa.Select:
		return false
	case *ssa.Go, *ssa.MapUpdate:
		return !sameWay
	case *ssa.Range:
		return !sameWay || !engine.IsMap(x.X.Type()) // the order of a map is random
	case *ssa.Store:
		return !sameWay || isOwnMemory(x.Addr)
	case *ssa.Call:
		return isStillCall(&x.Call, sameWay, depth)
	}
	return true
}

func isStillCall(call *ssa.CallCommon, sameWay bool, depth int) bool {
	if builtin, ok := call.Value.(*ssa.Builtin); ok {
		return !sameWay || !slices.Contains([]string{"copy", "delete", "clear", "recover"}, builtin.Name())
	}
	callee := call.StaticCallee()
	if callee == nil || callee.Pkg == nil {
		return false
	}
	if len(callee.Blocks) > 0 {
		return depth < maxStillCalls && !engine.AnyInstr(callee, func(instr ssa.Instruction) bool { return !isStill(instr, sameWay, depth+1) })
	}
	path, name := callee.Pkg.Pkg.Path(), callee.Name()
	if sameWay {
		isFormat := path == "fmt" && (strings.HasPrefix(name, "Sprint") || name == "Errorf")
		return isFormat || callee.Signature.Recv() == nil && slices.Contains([]string{"bytes", "errors", "math", "path", "strconv", "strings", "unicode", "unicode/utf8"}, path)
	}
	isInput := path == "fmt" && strings.Contains(strings.ToLower(name), "scan")
	return engine.IsPure(path) && !isInput && !(path == "time" && name == "Sleep")
}

// isOwnMemory reports whether addr is in an object that the function itself makes.
func isOwnMemory(addr ssa.Value) bool {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
		case *ssa.IndexAddr:
			addr = x.X
		case *ssa.Slice:
			addr = x.X
		case *ssa.Alloc, *ssa.MakeSlice:
			return true
		default:
			return false
		}
	}
}
