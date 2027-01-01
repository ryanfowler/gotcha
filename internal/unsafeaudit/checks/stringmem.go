package checks

import (
	"go/constant"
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

// isEmpty reports whether v is the constant 0, "", or nil, or a slice expression with the end 0, or with the same start and end.
func isEmpty(v ssa.Value) bool {
	if part, ok := v.(*ssa.Slice); ok && part.High != nil {
		if part.Low == part.High || part.Low != nil && constantNumber(part.Low) >= 0 && constantNumber(part.Low) == constantNumber(part.High) {
			return true
		}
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
		if doubt, fits := fitsAfter(args[0], args[1]); fits {
			return args[0], doubt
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

// possiblyFull is the assumption about an append if the code does not show the length and the capacity.
const possiblyFull = "The slice has free capacity for the new elements. If it has not, append makes a new array."

// fitsAfter reports whether append(s, added...) possibly writes to the memory after the end of s. Only a part of a slice has other elements
// there. A part with a limit for the capacity, s[i:j:j], possibly has no such memory. doubt is "" if the code shows that the elements fit.
func fitsAfter(s, added ssa.Value) (doubt string, fits bool) {
	part, ok := s.(*ssa.Slice)
	for ok && part.Max == nil && part.High != nil && isCallOn("len", part.High, part.X) { // b[:len(b)] is b
		part, ok = part.X.(*ssa.Slice)
	}
	if !ok || part.High == nil || part.Max != nil || isEmpty(added) || isCallOn("cap", part.High, part.X) {
		return "", false
	}
	made, ok := part.X.(*ssa.Call)
	if !ok || builtinName(&made.Call) != "Slice" {
		return possiblyFull, true
	}
	end, limit := constantNumber(part.High), constantNumber(made.Call.Args[1])
	if end < 0 || limit < 0 {
		return possiblyFull, !sameNumber(part.High, made.Call.Args[1])
	}
	if end >= limit {
		return "", false
	}
	if text, ok := added.(*ssa.Const); ok {
		return "", int64(len(constant.StringVal(text.Value))) <= limit-end
	}
	if list, ok := added.(*ssa.Slice); ok && list.Low == nil && list.High == nil && arrayOf(pointee(list.X.Type())) != nil {
		return "", arrayOf(pointee(list.X.Type())).Len() <= limit-end
	}
	return possiblyFull, true
}

// constantNumber returns the value of a constant, or of the length of a constant string. It is negative for a different value.
func constantNumber(v ssa.Value) int64 {
	if call, ok := v.(*ssa.Call); ok && builtinName(&call.Call) == "len" {
		if text, ok := call.Call.Args[0].(*ssa.Const); ok && text.Value != nil {
			return int64(len(constant.StringVal(text.Value)))
		}
	}
	if n, ok := engine.ConstantLen(v); ok {
		return n
	}
	return -1
}

// isCallOn reports whether v is a call of the builtin function name with the argument s, such as len(s).
func isCallOn(name string, v, s ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && builtinName(&call.Call) == name && call.Call.Args[0] == s
}

// sameNumber reports whether a and b are the same value, or the length of the same value.
func sameNumber(a, b ssa.Value) bool {
	call, ok := a.(*ssa.Call)
	return a == b || ok && builtinName(&call.Call) == "len" && isCallOn("len", b, call.Call.Args[0])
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
