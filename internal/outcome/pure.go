package outcome

import (
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells which functions always give the same answer for the same arguments. For example, strings.HasPrefix does, but a function
// that looks for a file does not.

// maxPureCalls is the number of calls that IsPure follows.
const maxPureCalls = 3

// IsPure reports whether the result of fn depends only on its arguments, which are strings, numbers, and bools. r can be nil.
func (r *Results) IsPure(fn *ssa.Function) bool {
	if r == nil {
		return hasPureCode(fn, 0)
	}
	known, ok := r.pure.Load(fn)
	if !ok {
		known, _ = r.pure.LoadOrStore(fn, hasPureCode(fn, 0))
	}
	return known.(bool)
}

// hasPureCode is IsPure without a memory.
func hasPureCode(fn *ssa.Function, depth int) bool {
	if fn == nil || depth > maxPureCalls {
		return false
	}
	if len(fn.Blocks) == 0 {
		if fn.Pkg == nil {
			return false
		}
		switch fn.Pkg.Pkg.Path() {
		case "bytes", "errors", "go/token", "math", "math/bits", "path", "path/filepath", "regexp", "strconv", "strings", "unicode", "unicode/utf16", "unicode/utf8":
			return fn.Name() != "EvalSymlinks" && fn.Name() != "Glob" && fn.Name() != "Abs"
		}
		return false
	}
	return !engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.DebugRef, *ssa.Phi, *ssa.BinOp, *ssa.If, *ssa.Jump, *ssa.Return, *ssa.Panic, *ssa.Alloc, *ssa.Convert, *ssa.ChangeType, *ssa.ChangeInterface,
			*ssa.MakeInterface, *ssa.Extract, *ssa.Field, *ssa.FieldAddr, *ssa.Index, *ssa.IndexAddr, *ssa.Slice, *ssa.Lookup, *ssa.Next, *ssa.Range, *ssa.TypeAssert:
			return false
		case *ssa.UnOp:
			return x.Op == token.ARROW || x.Op == token.MUL && !isOwn(x.X)
		case *ssa.Store:
			return !isOwn(x.Addr)
		case *ssa.Call:
			if _, ok := x.Call.Value.(*ssa.Builtin); ok {
				return false
			}
			return !hasPureCode(x.Call.StaticCallee(), depth+1)
		}
		return true
	})
}

// isOwn reports whether addr is in a variable of its function.
func isOwn(addr ssa.Value) bool {
	switch x := addr.(type) {
	case *ssa.Alloc:
		return true
	case *ssa.FieldAddr:
		return isOwn(x.X)
	case *ssa.IndexAddr:
		return isOwn(x.X)
	case *ssa.Slice:
		return isOwn(x.X)
	}
	return false
}
