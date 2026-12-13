package provenance

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// This file finds the writes to the elements of byte slices. The
// read-only check of package checks uses the result to find writes to
// the memory of a string.

// noteMutations records the []byte parameters of fn whose elements fn
// changes, directly or through a call.
func (a *pkgAnalysis) noteMutations(fn *ssa.Function) {
	hasByteSlice := false
	for _, p := range fn.Params {
		if isByteSlice(p.Type()) {
			hasByteSlice = true
			break
		}
	}
	if !hasByteSlice {
		return
	}
	sum := a.summaries[fn]
	mark := func(v ssa.Value) {
		for _, p := range sliceParams(v) {
			if idx := slices.Index(fn.Params, p); idx >= 0 && isByteSlice(p.Type()) {
				a.addIndex(&sum.MutatesByteSliceParam, idx)
				a.anyMutatesByteSlice = true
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

// sliceParams returns the parameters whose memory the slice v shares
// for sure: v is a parameter, or a slice expression of one, on every
// path. Code that copies the slice on one path before it writes is
// valid, and gives no parameter:
//
//	if !owned { b = slices.Clone(b) }
//	b[0] = 1
func sliceParams(v ssa.Value) []*ssa.Parameter {
	// Fast path: follow linear chains without allocating a visited map.
	cur := v
	for range 32 {
		switch x := cur.(type) {
		case *ssa.Parameter:
			return []*ssa.Parameter{x}
		case *ssa.Slice:
			cur = x.X
		case *ssa.ChangeType:
			cur = x.X
		case *ssa.Call:
			if reused, ok := appendInPlace(x.Common()); ok {
				cur = reused
			} else {
				return nil
			}
		case *ssa.Phi:
			goto slow
		default:
			return nil
		}
	}
slow:
	seen := make(map[ssa.Value]bool)
	// walk returns the parameters behind v. ok is false if v can be
	// memory that is not a parameter.
	var walk func(ssa.Value) (params []*ssa.Parameter, ok bool)
	walk = func(v ssa.Value) ([]*ssa.Parameter, bool) {
		if seen[v] {
			return nil, true // a loop: the first visit gives the answer
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Parameter:
			return []*ssa.Parameter{x}, true
		case *ssa.Slice:
			return walk(x.X)
		case *ssa.ChangeType:
			return walk(x.X)
		case *ssa.Call:
			if reused, ok := appendInPlace(x.Common()); ok {
				return walk(reused)
			}
		case *ssa.Phi:
			var all []*ssa.Parameter
			for _, edge := range x.Edges {
				params, ok := walk(edge)
				if !ok {
					return nil, false
				}
				all = append(all, params...)
			}
			return all, true
		}
		return nil, false
	}
	params, _ := walk(v)
	return params
}

// appendInPlace reports whether a call is append(s[i:j], ...). Such a
// call writes the new elements into the memory of s if the capacity
// permits. A plain append(s, ...) writes only after the end of s, which
// is not a change to the elements that the owner of s sees. A slice
// expression with a capacity limit, s[i:j:j], makes append copy.
func appendInPlace(common *ssa.CallCommon) (ssa.Value, bool) {
	b, ok := common.Value.(*ssa.Builtin)
	if !ok || b.Name() != "append" || len(common.Args) == 0 {
		return nil, false
	}
	s, ok := common.Args[0].(*ssa.Slice)
	if !ok || (s.Max != nil && sameLength(s.Max, s.High)) {
		// s[i:j:j] has no spare capacity: append copies the elements.
		return nil, false
	}
	return s, true
}

// sameLength reports whether two values are the same number by their
// form: one SSA value, equal constants, or len of the same operand.
func sameLength(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	if b == nil {
		return false
	}
	if ca, ok := a.(*ssa.Const); ok {
		cb, ok := b.(*ssa.Const)
		return ok && ca.Int64() == cb.Int64()
	}
	lenOf := func(v ssa.Value) ssa.Value {
		call, ok := v.(*ssa.Call)
		if !ok {
			return nil
		}
		if fn, ok := call.Common().Value.(*ssa.Builtin); !ok || fn.Name() != "len" {
			return nil
		}
		return call.Common().Args[0]
	}
	la := lenOf(a)
	return la != nil && la == lenOf(b)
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
		arg := args[idx]
		// binary.Read and binary.Decode take their destination as any.
		if mi, ok := arg.(*ssa.MakeInterface); ok {
			arg = mi.X
		}
		if isByteSlice(arg.Type()) {
			return []ssa.Value{arg}
		}
		return nil
	}
	if common.StaticCallee() != nil {
		callee := a.prog.SoleCallee(call)
		if callee == nil {
			return nil
		}
		sig := callee.Signature
		params := sig.Params().Len()
		if sig.Recv() != nil {
			params++
		}
		if params != len(args) {
			return nil
		}
		mutates := a.summary(callee).MutatesByteSliceParam
		if len(mutates) == 0 {
			return nil
		}
		var out []ssa.Value
		for _, idx := range mutates {
			if idx >= 0 && idx < len(args) {
				out = append(out, args[idx])
			}
		}
		return out
	}
	if !a.anyMutatesByteSlice || !slices.ContainsFunc(args, func(v ssa.Value) bool { return isByteSlice(v.Type()) }) {
		return nil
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
	"io.ReadFull":                    1,
	"io.ReadAtLeast":                 1,
	"syscall.Read":                   1,
	"syscall.Pread":                  1,
	"syscall.Recvfrom":               1,
	"golang.org/x/sys/unix.Read":     1,
	"golang.org/x/sys/unix.Pread":    1,
	"golang.org/x/sys/unix.Recvfrom": 1,
	"crypto/rand.Read":               0,
	"math/rand.Read":                 0,
	"crypto/subtle.XORBytes":         0,
	"encoding/ascii85.Encode":        0,
	"encoding/ascii85.Decode":        0,
	"encoding/binary.Decode":         2,
	"encoding/binary.Encode":         0,
	"encoding/binary.PutUvarint":     0,
	"encoding/binary.PutVarint":      0,
	"encoding/binary.Read":           2,
	"encoding/hex.Encode":            0,
	"encoding/hex.Decode":            0,
	"unicode/utf8.EncodeRune":        0,
}

// fillsBuffer reports whether the target of a call fills a byte slice
// by contract, and gives the index of that parameter in args (including
// receiver at index 0 unless bound). It knows the methods Read, ReadAt,
// binary.ByteOrder.PutUint*, cipher.Stream.XORKeyStream, cipher.Block
// Encrypt/Decrypt, cipher.BlockMode.CryptBlocks, base64/base32 Encode/Decode,
// big.Int.FillBytes, and the package functions in bufferFuncs.
func fillsBuffer(common *ssa.CallCommon) (int, bool) {
	obj := common.Method
	bound := false
	if !common.IsInvoke() {
		callee := common.StaticCallee()
		if callee == nil {
			return 0, false
		}
		bound = strings.HasPrefix(callee.Synthetic, "bound method")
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
	if sig.Params().Len() == 0 || !isByteSlice(sig.Params().At(0).Type()) {
		return 0, false
	}
	idx := 1
	if bound {
		idx = 0
	}
	name := obj.Name()
	if name == "Read" || name == "ReadAt" {
		return idx, true
	}
	if obj.Pkg() == nil {
		return 0, false
	}
	switch obj.Pkg().Path() {
	case "encoding/binary":
		switch name {
		case "PutUint16", "PutUint32", "PutUint64":
			return idx, true
		}
	case "crypto/cipher":
		switch name {
		case "XORKeyStream", "Encrypt", "Decrypt", "CryptBlocks":
			return idx, true
		}
	case "encoding/base64", "encoding/base32":
		if name == "Encode" || name == "Decode" {
			return idx, true
		}
	case "math/big":
		if name == "FillBytes" {
			return idx, true
		}
	}
	return 0, false
}
