package misuse

import (
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// makesHash reports whether fn makes a hash without data. A function of the program can give a hash that has some data
// already, and so can a method of an object, which has a pointer as its receiver.
func makesHash(fn *types.Func) bool {
	if fn == nil || fn.Pkg() == nil {
		return false
	}
	if recv := fn.Signature().Recv(); recv != nil {
		if _, ok := types.Unalias(recv.Type()).(*types.Pointer); ok {
			return false
		}
	}
	path := fn.Pkg().Path()
	return path == "crypto" || path == "hash" || strings.HasPrefix(path, "crypto/") || strings.HasPrefix(path, "hash/") ||
		strings.HasPrefix(path, "golang.org/x/crypto/")
}

// CheckUnhashedData reports the calls of Sum that get data, if the hash has no data:
//
//	hash := sha256.New().Sum([]byte(password)) // the password, and then the hash of nothing
func CheckUnhashedData(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				sum, ok := instr.(*ssa.Call)
				if !ok || !isHashMethod(&sum.Call, "Sum") || isEmptySlice(sum.Call.Args[0]) {
					continue
				}
				if made := newHash(sum.Call.Value); made != nil && !getsData(made) {
					reportUnhashedData(c, fn, made, sum)
				}
			}
		}
	}
}

// isHashMethod reports whether call calls one of the methods of the interface hash.Hash.
func isHashMethod(call *ssa.CallCommon, names ...string) bool {
	return call.IsInvoke() && call.Method.Pkg() != nil && call.Method.Pkg().Path() == "hash" && slices.Contains(names, call.Method.Name())
}

// newHash returns the value of the call that makes the hash v, or nil if a different function makes it.
func newHash(v ssa.Value) ssa.Value {
	v = engine.Origin(v)
	made := v
	if result, ok := v.(*ssa.Extract); ok {
		made = result.Tuple
	}
	call, ok := made.(*ssa.Call)
	if !ok {
		return nil
	}
	if callee := inspect.CalleeOf(&call.Call); !makesHash(callee) {
		return nil
	}
	return v
}

// getsData reports whether the code can write data to the hash: it calls a different method than those that only
// read the hash, or gives the hash to other code. A comparison with nil does not change the hash.
func getsData(hash ssa.Value) bool {
	return slices.ContainsFunc(inspect.UsesOfObject(hash), func(use ssa.Instruction) bool {
		if _, ok := use.(*ssa.BinOp); ok {
			return false
		}
		call, ok := use.(ssa.CallInstruction)
		return !ok || !isHashMethod(call.Common(), "Sum", "Reset", "Size", "BlockSize")
	})
}

// isEmptySlice reports whether v has no elements. Sum can use its memory for the hash.
func isEmptySlice(v ssa.Value) bool {
	v = engine.Origin(v)
	switch x := v.(type) {
	case *ssa.Slice:
		if x.High != nil && isZero(x.High) {
			return true
		}
	case *ssa.Convert:
		text, ok := x.X.(*ssa.Const)
		return ok && text.Value != nil && constant.StringVal(text.Value) == ""
	}
	return hasNoElements(v)
}

func reportUnhashedData(c *inspect.Checker, fn *ssa.Function, made ssa.Value, sum *ssa.Call) {
	c.Emit(fn, report.RuleUnhashedData, sum.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the hash does not contain the data",
		"Sum does not hash its argument, and no code writes data to the hash from "+c.At(made.Pos())+
			", so the result is the argument and then the hash of no data; call Write with the data and then Sum(nil)",
		[]report.Evidence{
			{Pos: made.Pos(), Label: "the new hash has no data"},
			{Pos: sum.Pos(), Label: "Sum only appends the hash to its argument", Kind: report.StepConflict},
		})
}
