package provenance

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// This file finds the writes to the elements of byte slices. The
// read-only check of package checks uses the result to find writes to
// the memory of a string.

// noteMutations records the []byte parameters of fn whose elements fn
// changes, directly or through a call.
func (a *pkgAnalysis) noteMutations(fn *ssa.Function) {
	sum := a.summaries[fn]
	mark := func(v ssa.Value) {
		for _, p := range sliceParams(v) {
			if idx := slices.Index(fn.Params, p); idx >= 0 && isByteSlice(p.Type()) {
				a.addIndex(&sum.MutatesByteSliceParam, idx)
			}
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if elem, ok := x.Addr.(*ssa.IndexAddr); ok {
					mark(elem.X)
				}
			case ssa.CallInstruction:
				for _, arg := range a.mutated(x) {
					mark(arg)
				}
			}
		}
	}
}

// sliceParams returns the parameters whose memory the slice v can
// share: v itself, or the operand of a slice expression, on any path.
func sliceParams(v ssa.Value) []*ssa.Parameter {
	var out []*ssa.Parameter
	seen := make(map[ssa.Value]bool)
	var walk func(ssa.Value)
	walk = func(v ssa.Value) {
		if seen[v] {
			return
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Parameter:
			out = append(out, x)
		case *ssa.Slice:
			walk(x.X)
		case *ssa.ChangeType:
			walk(x.X)
		case *ssa.Phi:
			for _, edge := range x.Edges {
				walk(edge)
			}
		case *ssa.Call:
			if reused, ok := appendInPlace(x.Common()); ok {
				walk(reused)
			}
		}
	}
	walk(v)
	return out
}

// appendInPlace reports whether a call is append(s[i:j], ...). Such a
// call writes the new elements into the memory of s if the capacity
// permits. A plain append(s, ...) writes only after the end of s, which
// is not a change to the elements that the owner of s sees.
func appendInPlace(common *ssa.CallCommon) (ssa.Value, bool) {
	b, ok := common.Value.(*ssa.Builtin)
	if !ok || b.Name() != "append" || len(common.Args) == 0 {
		return nil, false
	}
	s, ok := common.Args[0].(*ssa.Slice)
	return s, ok
}

// mutated implements Result.Mutated.
func (a *pkgAnalysis) mutated(call ssa.CallInstruction) []ssa.Value {
	common := call.Common()
	if b, ok := common.Value.(*ssa.Builtin); ok {
		switch b.Name() {
		case "copy", "clear":
			if _, isSlice := common.Args[0].Type().Underlying().(*types.Slice); isSlice {
				return common.Args[:1]
			}
		case "append":
			if reused, ok := appendInPlace(common); ok {
				return []ssa.Value{reused}
			}
		}
		return nil
	}

	// args[i] is the argument for parameter i of the callee. Index 0 is
	// the receiver of a method.
	args := common.Args
	if common.IsInvoke() {
		args = append([]ssa.Value{common.Value}, args...)
	}
	if idx, ok := fillsBuffer(common); ok && idx < len(args) {
		return []ssa.Value{args[idx]}
	}
	callees := a.prog.Callees(call)
	if len(callees) == 0 {
		return nil
	}
	// With several possible callees, an argument counts only if every
	// callee changes it.
	var indices []int
	for i, callee := range callees {
		// Count the parameters from the signature: a function of
		// another package has no parameter values.
		sig := callee.Signature
		params := sig.Params().Len()
		if sig.Recv() != nil {
			params++
		}
		if params != len(args) {
			return nil // a bound method or a wrapper: the indices differ
		}
		mutates := a.summary(callee).MutatesByteSliceParam
		if i == 0 {
			indices = slices.Clone(mutates)
			continue
		}
		indices = slices.DeleteFunc(indices, func(idx int) bool { return !slices.Contains(mutates, idx) })
	}
	var out []ssa.Value
	for _, idx := range indices {
		if idx < len(args) {
			out = append(out, args[idx])
		}
	}
	return out
}

// bufferFuncs lists functions that fill a byte slice by contract, with
// the index of the parameter. The analysis cannot see the write in
// their bodies: it is in the kernel or in assembly.
var bufferFuncs = map[string]int{
	"io.ReadFull":                 1,
	"io.ReadAtLeast":              1,
	"syscall.Read":                1,
	"syscall.Pread":               1,
	"syscall.Recvfrom":            1,
	"golang.org/x/sys/unix.Read":  1,
	"golang.org/x/sys/unix.Pread": 1,
	"crypto/rand.Read":            0,
	"math/rand.Read":              0,
}

// fillsBuffer reports whether the target of a call fills a byte slice
// by contract, and gives the index of that parameter. It knows the
// methods Read and ReadAt of io.Reader and io.ReaderAt, through an
// interface or on a concrete type such as *os.File, and the functions
// of bufferFuncs.
func fillsBuffer(common *ssa.CallCommon) (int, bool) {
	obj := common.Method
	if !common.IsInvoke() {
		callee := common.StaticCallee()
		if callee == nil {
			return 0, false
		}
		obj, _ = callee.Object().(*types.Func)
	}
	if obj == nil {
		return 0, false
	}
	sig := obj.Signature()
	if sig.Recv() == nil {
		if obj.Pkg() == nil {
			return 0, false
		}
		idx, ok := bufferFuncs[obj.Pkg().Path()+"."+obj.Name()]
		return idx, ok
	}
	if (obj.Name() == "Read" || obj.Name() == "ReadAt") && sig.Params().Len() > 0 && isByteSlice(sig.Params().At(0).Type()) {
		return 1, true
	}
	return 0, false
}
