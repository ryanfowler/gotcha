package checks

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// maxStringCalls is the number of functions through which the check follows a slice.
const maxStringCalls = 3

// stringMemory returns the value that has the memory of a string and becomes v, or nil if v possibly has different memory:
//
//	b := unsafe.Slice(unsafe.StringData(s), len(s))
//	b := *(*[]byte)(unsafe.Pointer(&s))
//
// It also follows variables, and the results of functions of the package. sometimes is true if v has no such memory on some paths: v is nil,
// or a function also gives different memory.
func stringMemory(v ssa.Value, depth int, seen map[ssa.Value]bool) (origin ssa.Value, sometimes bool) {
	if seen[v] || depth > maxStringCalls {
		return nil, false
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Slice:
		if isStringData(x.X) { // (*[4]byte)(unsafe.Pointer(unsafe.StringData(s)))[:2]
			return x, false
		}
		return stringMemory(x.X, depth, seen)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if engine.IsNilConst(edge) {
				sometimes = true
				continue
			}
			from, some := stringMemory(edge, depth, seen)
			if from == nil {
				return nil, false
			}
			origin, sometimes = from, sometimes || some
		}
		return origin, sometimes
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return nil, false
		}
		if view, ok := x.X.(*ssa.Convert); ok && isByteSlice(x.Type()) {
			if text, ok := view.X.(*ssa.Convert); ok && isString(pointee(text.X.Type())) {
				if holdsSliceMemory(text.X) {
					return nil, false
				}
				return x, false
			}
			return nil, false
		}
		if value, ok := engine.SoleValue(x.X); ok {
			return stringMemory(value, depth, seen)
		}
	case *ssa.Call:
		if builtinName(&x.Call) == "Slice" && isStringData(x.Call.Args[0]) {
			return x, false
		}
		return stringResult(x, depth, seen)
	}
	return nil, false
}

// stringResult is stringMemory for the result of a call.
func stringResult(call *ssa.Call, depth int, seen map[ssa.Value]bool) (origin ssa.Value, sometimes bool) {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, false
	}
	for _, b := range callee.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		from, some := stringMemory(ret.Results[0], depth+1, seen)
		if from != nil {
			origin = call
		}
		sometimes = sometimes || some || from == nil
	}
	return origin, sometimes
}

// isStringData reports whether v is the address of the bytes of a string.
func isStringData(v ssa.Value) bool {
	for {
		convert, ok := v.(*ssa.Convert)
		if !ok {
			break
		}
		v = convert.X
	}
	data, ok := v.(*ssa.Call)
	return ok && builtinName(&data.Call) == "StringData" && !isSliceMemory(data.Call.Args[0])
}

// isSliceMemory reports whether text is a string from unsafe.String. Its bytes are the memory of a slice, which the code can possibly change.
func isSliceMemory(text ssa.Value) bool {
	if load, ok := text.(*ssa.UnOp); ok && load.Op == token.MUL {
		if value, ok := engine.SoleValue(load.X); ok {
			text = value
		}
	}
	made, ok := text.(*ssa.Call)
	return ok && builtinName(&made.Call) == "String"
}

// holdsSliceMemory reports whether the code stores a string for which isSliceMemory is true in the variable with the address addr.
func holdsSliceMemory(addr ssa.Value) bool {
	refs := addr.Referrers()
	return refs != nil && slices.ContainsFunc(*refs, func(ref ssa.Instruction) bool {
		store, ok := ref.(*ssa.Store)
		return ok && store.Addr == addr && isSliceMemory(store.Val)
	})
}

// written returns the slice whose elements instr changes, or nil. It examines the functions of the package. doubt is the condition with which
// a called function changes the slice, or "".
func (c *checker) written(instr ssa.Instruction, depth int) (slice ssa.Value, doubt string) {
	if store, ok := instr.(*ssa.Store); ok {
		if elem, ok := store.Addr.(*ssa.IndexAddr); ok {
			return elem.X, ""
		}
		return nil, ""
	}
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return nil, ""
	}
	args := call.Common().Args
	switch builtinName(call.Common()) {
	case "copy", "clear":
		return args[0], ""
	case "append":
		// append writes to the memory after the end of its argument. Only a part of a slice has other elements there. A part with a limit
		// for the capacity, s[i:j:j], possibly has no such memory.
		if part, ok := args[0].(*ssa.Slice); ok && part.High != nil && part.Max == nil {
			return part, ""
		}
		return nil, ""
	}
	callee := call.Common().StaticCallee()
	if callee == nil || depth >= maxStringCalls || !slices.ContainsFunc(args, func(v ssa.Value) bool { return isByteSlice(v.Type()) }) {
		return nil, ""
	}
	for _, b := range callee.Blocks {
		for _, inner := range b.Instrs {
			part, innerDoubt := c.written(inner, depth+1)
			i := slices.IndexFunc(callee.Params, func(p *ssa.Parameter) bool { return part != nil && isPartOf(part, p) })
			if i < 0 {
				continue
			}
			here, found := c.outcomes.DoubtAt(inner)
			if !found {
				continue
			}
			if here == "" {
				here = innerDoubt
			}
			if here == "" {
				return args[i], ""
			}
			slice, doubt = args[i], here
		}
	}
	return slice, doubt
}

// isPartOf reports whether v is the slice p, or a slice expression of it.
func isPartOf(v ssa.Value, p *ssa.Parameter) bool {
	for {
		part, ok := v.(*ssa.Slice)
		if !ok {
			return v == p
		}
		v = part.X
	}
}

func builtinName(call *ssa.CallCommon) string {
	if b, ok := call.Value.(*ssa.Builtin); ok {
		return b.Name()
	}
	return ""
}
