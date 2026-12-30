package misuse

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkSelfCalls reports the functions that call themselves again without end. Usually the author wanted the method of an
// embedded value with the same name:
//
//	func (s *store) Update(id string) error { return s.Update(id) }
//
// There are two proofs. Each run of the function gets to the call. Or the call has the same arguments, so the next run takes the
// same way. In both proofs, isPermitted must be true for all code before the call: a different instruction can possibly end the
// run, wait, or change the way of the next run.
func checkSelfCalls(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
		if call.Call.StaticCallee() == nil || c.Prog.SoleCallee(call) != fn || isMark(fn) || endsInPanic(call.Block()) {
			return
		}
		same := givesSame(call)
		before := blocksBefore(call)
		always := !slices.ContainsFunc(before, func(b *ssa.BasicBlock) bool {
			return b != call.Block() && slices.ContainsFunc(b.Succs, func(next *ssa.BasicBlock) bool { return !slices.Contains(before, next) })
		})
		if !always && !same {
			return
		}
		var doubts []string
		for _, b := range before {
			for _, instr := range b.Instrs {
				if instr == call {
					break
				}
				if !isPermitted(instr, same) || c.Prog.InLoop(instr) {
					return
				}
				if x, ok := instr.(*ssa.Call); ok && isFormat(inspect.CalleeName(x)) && len(doubts) == 0 {
					doubts = append(doubts, "No method that "+inspect.CalleeName(x)+" calls ends the run or changes a value.")
				}
			}
		}
		if !always {
			open, found := c.Outcomes().WayTo(nil, call, nil, nil)
			if !found {
				return
			}
			if open != nil {
				doubts = append(doubts, outcome.Doubt(c.Pass.Fset, open))
			}
		}
		name := fn.Name()
		f := c.Emit(fn, report.RuleEndlessMarshal, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			name+" calls itself without end",
			"this calls "+name+" again, and the new call gets to the same place, until the program has no more stack or memory and stops; call the function that has to do the work, for example the method of an embedded value",
			[]report.Evidence{{Pos: call.Pos(), Label: "this calls " + name + " again", Kind: report.StepConflict}})
		if f != nil {
			f.Confirm(doubts...)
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

// givesSame reports whether each argument of call is the same parameter of the function that has the call.
func givesSame(call *ssa.Call) bool {
	for i, arg := range call.Call.Args {
		if load, ok := arg.(*ssa.UnOp); ok && load.Op == token.MUL {
			arg, _ = engine.SoleValueAt(load)
		}
		if arg == nil || engine.Origin(arg) != call.Parent().Params[i] {
			return false
		}
	}
	return true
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

// isPermitted reports whether instr surely returns and changes nothing outside of the function. If same is true, instr gets the
// same values in each run. It can then panic, but only in the first run.
func isPermitted(instr ssa.Instruction, same bool) bool {
	switch x := instr.(type) {
	case *ssa.Alloc, *ssa.Phi, *ssa.Field, *ssa.ChangeType, *ssa.ChangeInterface, *ssa.Convert, *ssa.Extract, *ssa.Jump, *ssa.If, *ssa.DebugRef:
		return true
	case *ssa.MakeInterface:
		return types.NewMethodSet(x.X.Type()).Len() == 0 // a method String possibly changes the value
	case *ssa.UnOp:
		return x.Op != token.ARROW && (x.Op != token.MUL || same || isOwnMemory(x.X))
	case *ssa.FieldAddr:
		return same || isOwnMemory(x)
	case *ssa.Store:
		return isOwnMemory(x.Addr)
	case *ssa.IndexAddr: // the list of the arguments of fmt.Sprint
		return isOwnMemory(x)
	case *ssa.Slice:
		return x.Low == nil && x.High == nil && x.Max == nil && isOwnMemory(x.X)
	case *ssa.BinOp:
		canPanic := slices.Contains([]token.Token{token.QUO, token.REM, token.SHL, token.SHR}, x.Op)
		return !canPanic && (same || inspect.IsBasic(x.X.Type(), types.IsConstType) || engine.IsNilConst(x.Y)) // interfaces can panic
	case *ssa.Call:
		if inspect.IsBuiltin(&x.Call, "len") {
			_, isChan := x.Call.Args[0].Type().Underlying().(*types.Chan)
			return !isChan
		}
		return isFormat(inspect.CalleeName(x)) || slices.Contains(permittedFuncs, inspect.CalleeName(x))
	}
	return false
}

// permittedFuncs has frequent functions that always return, and whose result depends only on their arguments.
var permittedFuncs = []string{
	"errors.New", "strconv.Itoa", "strings.Contains", "strings.EqualFold", "strings.HasPrefix", "strings.HasSuffix", "strings.ToLower",
	"strings.ToUpper", "strings.TrimPrefix", "strings.TrimSpace", "strings.TrimSuffix",
}

// isFormat reports whether the function formats its arguments. It can then call a method such as String of a value.
func isFormat(name string) bool {
	return name == "fmt.Errorf" || strings.HasPrefix(name, "fmt.Sprint") || strings.HasPrefix(name, "fmt.Print") || strings.HasPrefix(name, "log.Print")
}

// isOwnMemory reports whether addr is a constant place in a variable that each run makes again.
func isOwnMemory(addr ssa.Value) bool {
	switch x := addr.(type) {
	case *ssa.Alloc:
		return true
	case *ssa.FieldAddr:
		return isOwnMemory(x.X)
	case *ssa.IndexAddr:
		_, isConst := x.Index.(*ssa.Const)
		return isConst && isOwnMemory(x.X)
	}
	return false
}
