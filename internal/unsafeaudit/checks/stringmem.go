package checks

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// maxStringCalls is the number of functions through which the check follows a slice.
const maxStringCalls = 3

// The assumptions about a slice that possibly does not have the memory of a string.
const (
	onSomePaths   = "The slice has the memory of the string at this time. On other paths, it has no such memory."
	unknownString = "The string does not come from unsafe.String with memory that the code can change."
)

// stringMemory returns the value that has the memory of a string and becomes v, or nil if v possibly has different memory:
//
//	b := unsafe.Slice(unsafe.StringData(s), len(s))
//	b := *(*[]byte)(unsafe.Pointer(&s))
//
// It also follows variables, and the results of functions of the package. doubts has the assumptions with which v has this memory.
func stringMemory(v ssa.Value, depth int, seen map[ssa.Value]bool) (origin ssa.Value, doubts []string) {
	if seen[v] || depth > maxStringCalls {
		return nil, nil
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Slice:
		if text := stringOfData(x.X); text != nil { // (*[4]byte)(unsafe.Pointer(unsafe.StringData(s)))[:2]
			return fromString(x, text)
		}
		return stringMemory(x.X, depth, seen)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if engine.IsNilConst(edge) {
				doubts = append(doubts, onSomePaths)
				continue
			}
			from, more := stringMemory(edge, depth, seen)
			if from == nil {
				return nil, nil
			}
			origin, doubts = from, append(doubts, more...)
		}
		return origin, doubts
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return nil, nil
		}
		if view, ok := x.X.(*ssa.Convert); ok && isByteSlice(x.Type()) {
			if text, ok := view.X.(*ssa.Convert); ok && isString(pointee(text.X.Type())) {
				return fromString(x, storedValues(text.X)...)
			}
			return nil, nil
		}
		if value, ok := engine.SoleValue(x.X); ok {
			return stringMemory(value, depth, seen)
		}
	case *ssa.Call:
		if builtinName(&x.Call) == "Slice" {
			if text := stringOfData(x.Call.Args[0]); text != nil && !isEmpty(x.Call.Args[1]) {
				return fromString(x, text)
			}
			return nil, nil
		}
		return stringResult(x, depth, seen)
	}
	return nil, nil
}

// stringResult is stringMemory for the result of a call.
func stringResult(call *ssa.Call, depth int, seen map[ssa.Value]bool) (origin ssa.Value, doubts []string) {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, nil
	}
	for _, b := range callee.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		from, more := stringMemory(ret.Results[0], depth+1, seen)
		if from == nil {
			more = []string{onSomePaths}
		} else {
			origin = call
		}
		doubts = append(doubts, more...)
	}
	return origin, doubts
}

// stringOfData returns the string for which v is the address of its bytes, or nil.
func stringOfData(v ssa.Value) ssa.Value {
	for {
		convert, ok := v.(*ssa.Convert)
		if !ok {
			break
		}
		v = convert.X
	}
	if data, ok := v.(*ssa.Call); ok && builtinName(&data.Call) == "StringData" {
		return data.Call.Args[0]
	}
	return nil
}

// storedValues returns the values that the code stores in the variable with the address addr, or addr itself if there is none.
func storedValues(addr ssa.Value) (values []ssa.Value) {
	if refs := addr.Referrers(); refs != nil {
		for _, ref := range *refs {
			if store, ok := ref.(*ssa.Store); ok && store.Addr == addr {
				values = append(values, store.Val)
			}
		}
	}
	if values == nil {
		return []ssa.Value{addr}
	}
	return values
}

// fromString returns the results of stringMemory for a slice with the bytes of one of the texts. The bytes of a string from unsafe.String are
// the memory of a slice, which the code can possibly change. An empty string has no bytes. Only the bytes of a constant and of a copy,
// string(b), are surely read-only.
func fromString(slice ssa.Value, texts ...ssa.Value) (origin ssa.Value, doubts []string) {
	for _, text := range texts {
		if load, ok := text.(*ssa.UnOp); ok && load.Op == token.MUL {
			if value, ok := engine.SoleValue(load.X); ok {
				text = value
			}
		}
		if made, ok := text.(*ssa.Call); isEmpty(text) || ok && builtinName(&made.Call) == "String" {
			return nil, nil
		}
		_, known := text.(*ssa.Const)
		if copied, ok := text.(*ssa.Convert); ok {
			_, known = copied.X.Type().Underlying().(*types.Slice)
		}
		if !known {
			doubts = []string{unknownString}
		}
	}
	return slice, doubts
}

// isEmpty reports whether v is the constant 0, "", or nil, or a slice expression with the end 0.
func isEmpty(v ssa.Value) bool {
	if part, ok := v.(*ssa.Slice); ok && part.High != nil {
		v = part.High
	}
	c, ok := v.(*ssa.Const)
	return ok && (c.Value == nil || c.Value.ExactString() == "0" || c.Value.ExactString() == `""`)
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
		if slices.ContainsFunc(args, isEmpty) {
			return nil, ""
		}
		return args[0], ""
	case "append":
		// append writes to the memory after the end of its argument. Only a part of a slice has other elements there. A part with a limit
		// for the capacity, s[i:j:j], possibly has no such memory.
		if part, ok := args[0].(*ssa.Slice); ok && part.High != nil && part.Max == nil && !isEmpty(args[1]) {
			return part, ""
		}
		return nil, ""
	}
	callee := call.Common().StaticCallee()
	if callee == nil || len(callee.Params) != len(args) || depth >= maxStringCalls || !slices.ContainsFunc(args, func(v ssa.Value) bool { return isByteSlice(v.Type()) }) {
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
