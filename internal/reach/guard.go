package reach

import (
	"go/token"
	"go/types"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// guards holds the instructions of a function after which the function can be the
// only one that runs, although it holds no lock of package sync:
//
//   - a call of a method such as Acquire;
//   - an operation on a channel, which can be a semaphore;
//   - a change of a flag, under a lock or with an atomic operation. Other runs
//     that see the flag can return;
//   - a call of runtime.Callers. The code then depends on its callers.
type guards []ssa.Instruction

func guardsOf(fi *lockset.FuncInfo) guards {
	var out guards
	for _, t := range fi.Touches {
		if t.Kind == facts.AccessWrite && len(t.Locks)+len(t.Maybe) > 0 {
			out = append(out, t.At())
		}
	}
	for _, b := range fi.Fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Send:
				out = append(out, instr)
			case *ssa.Select:
				if slices.ContainsFunc(x.States, func(s *ssa.SelectState) bool { return s.Dir == types.SendOnly }) {
					out = append(out, instr)
				}
			case *ssa.UnOp:
				// A loop that receives gets events, and not a lock.
				if x.Op == token.ARROW && !repeats(x) {
					out = append(out, instr)
				}
			case *ssa.Call:
				if worksAsLock(&x.Call) {
					out = append(out, instr)
				}
			}
		}
	}
	return out
}

// repeats reports whether instr is in a loop.
func repeats(instr ssa.Instruction) bool {
	return engine.Reaches(instr, instr, func(ssa.Instruction) bool { return false }, nil)
}

// protect reports whether other runs of the code possibly cannot run instr at
// the same time: a guard can come before instr, or instr is for tests.
func (g guards) protect(instr ssa.Instruction) bool {
	if onlyInTests(instr) {
		return true
	}
	for _, at := range g {
		if at != instr && engine.MayPrecede(at, instr, nil) {
			return true
		}
	}
	return false
}

// testName matches the name of a flag such as isUnderTest, and not latest.
var testName = regexp.MustCompile(`(^t|[a-z0-9_]T|^T|_t)est(s|ing|Mode)?($|[^a-z])`)

// onlyInTests reports whether instr runs only if a flag for tests is set.
func onlyInTests(instr ssa.Instruction) bool {
	found := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		name := ""
		switch x := branch.Cond.(type) {
		case *ssa.UnOp:
			if isVariable(x) {
				name = variableName(x)
			}
		case *ssa.Call:
			if callee := x.Call.StaticCallee(); callee != nil {
				name = callee.Name()
			}
		}
		found = found || holds && testName.MatchString(name[strings.LastIndex(name, ".")+1:])
	})
	return found
}

// worksAsLock reports whether a call can have the effect of a lock. The lock
// sets know the locks of package sync.
func worksAsLock(call *ssa.CallCommon) bool {
	name := ""
	if call.IsInvoke() {
		name = call.Method.Name()
	} else if callee := call.StaticCallee(); callee != nil {
		name = callee.Name()
		switch pkg := callee.Pkg; {
		case pkg == nil:
		case pkg.Pkg.Path() == "sync":
			return false
		case pkg.Pkg.Path() == "sync/atomic":
			return strings.Contains(name, "Swap")
		case pkg.Pkg.Path() == "runtime":
			return strings.HasPrefix(name, "Caller")
		}
	}
	name = strings.ToLower(name)
	for _, prefix := range []string{"lock", "rlock", "trylock", "tryrlock", "acquire", "tryacquire", "getlock", "wait"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ifNotSet reports whether instr runs only if a variable has no value yet, and
// the function or a function that it calls then sets the variable. Such code does
// nothing if the start of the program sets the variable. A condition on a
// variable that this code does not set, such as a configuration flag, can hold
// for each request.
func ifNotSet(instr ssa.Instruction) bool {
	found := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		if found {
			return
		}
		if isVariable(branch.Cond) && !holds {
			found = sets(instr.Parent(), variableName(branch.Cond), callDepth) // a flag such as s.initialized
		}
		cmp, ok := branch.Cond.(*ssa.BinOp)
		if !ok {
			return
		}
		v := cmp.X
		if call, ok := v.(*ssa.Call); ok && len(call.Call.Args) == 1 { // len(s.items) == 0
			if b, ok := call.Call.Value.(*ssa.Builtin); ok && b.Name() == "len" {
				v = call.Call.Args[0]
			}
		}
		if !isVariable(v) {
			return
		}
		zero, ok := cmp.Y.(*ssa.Const)
		if ok && (zero.Value == nil || zero.Value.ExactString() == `""` || zero.Value.ExactString() == "0") {
			unset := cmp.Op == token.EQL && holds || cmp.Op == token.NEQ && !holds
			found = found || unset && sets(instr.Parent(), variableName(v), callDepth)
		}
	})
	return found
}

// callDepth is the number of calls that sets follows. An initialization usually
// assigns its variable in the function with the condition, or near to it.
const callDepth = 3

// sets reports whether fn can change the variable with the given name, itself or
// through static calls.
func sets(fn *ssa.Function, name string, depth int) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if variableName(x.Addr) == name {
					return true
				}
			case *ssa.MapUpdate:
				if variableName(x.Map) == name {
					return true
				}
			case ssa.CallInstruction:
				// The call can change the variable through its address.
				if slices.ContainsFunc(x.Common().Args, func(arg ssa.Value) bool {
					_, load := arg.(*ssa.UnOp)
					return !load && variableName(arg) == name
				}) {
					return true
				}
				if callee := x.Common().StaticCallee(); callee != nil && callee != fn && depth > 0 && sets(callee, name, depth-1) {
					return true
				}
			}
		}
	}
	return false
}

// isVariable reports whether v is the value of a field or of a package variable.
func isVariable(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	switch load.X.(type) {
	case *ssa.FieldAddr, *ssa.Global:
		return true
	}
	return false
}
