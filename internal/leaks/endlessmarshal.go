package leaks

import (
	"go/types"
	"regexp"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// encodes has the functions that call the method with the given name, if the value has this method.
var encodes = map[string]*regexp.Regexp{
	"MarshalJSON":   regexp.MustCompile(`(^|/)(encoding/json|go-json|sonic)\.Marshal(Indent)?$`),
	"UnmarshalJSON": regexp.MustCompile(`(^|/)(encoding/json|go-json|sonic)\.Unmarshal$`),
	"MarshalBSON":   regexp.MustCompile(`(^|/)bson\.Marshal$`),
	"UnmarshalBSON": regexp.MustCompile(`(^|/)bson\.Unmarshal$`),
	"MarshalXML":    regexp.MustCompile(`^\(\*encoding/xml\.Encoder\)\.Encode(Element)?$`),
	"UnmarshalXML":  regexp.MustCompile(`^\(\*encoding/xml\.Decoder\)\.Decode(Element)?$`),
	"UnmarshalYAML": regexp.MustCompile(`^\(\*(gopkg\.in|go\.yaml\.in)/yaml(\.v3|/v3|/v4)\.Node\)\.Decode$`),
}

// checkEndlessMarshals reports the methods such as MarshalJSON that give their receiver to the encoder, which then calls
// the method again:
//
//	func (t *T) MarshalJSON() ([]byte, error) { return json.Marshal(t) }
func (c *checker) checkEndlessMarshals() {
	for _, fn := range c.prog.Funcs {
		encoder := encodes[fn.Name()]
		if c.skip(fn.Pos()) || encoder == nil || fn.Signature.Recv() == nil {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || !runsEncoder(call, fn, encoder) {
					continue
				}
				for _, arg := range call.Call.Args {
					if value, ok := arg.(*ssa.MakeInterface); ok && encodesAgain(value.X, fn) {
						c.emit(fn, report.RuleEndlessMarshal, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
							fn.Name()+" calls itself without end",
							"the package calls "+fn.Name()+" for this value, and this method gives it the same value again, until the stack overflows; convert the receiver to a type without methods, as in type plain T",
							[]report.Evidence{{Pos: call.Pos(), Label: "this calls " + fn.Name() + " again", Kind: report.StepConflict}})
						break
					}
				}
			}
		}
	}
}

// runsEncoder reports whether call gives a value to the encoder. A decoder must get the data of the method. If it gets
// other data, for example a part of the data, the method can come to an end.
func runsEncoder(call *ssa.Call, fn *ssa.Function, encoder *regexp.Regexp) bool {
	if given, ok := engine.Origin(call.Call.Value).(*ssa.Parameter); ok && fn.Name() == "UnmarshalYAML" {
		return slices.Contains(fn.Params, given) // func(unmarshal func(any) error) error
	}
	callee := calleeOf(&call.Call)
	if callee == nil || !encoder.MatchString(callee.FullName()) {
		return false
	}
	if fn.Name() == "UnmarshalJSON" || fn.Name() == "UnmarshalBSON" || fn.Name() == "UnmarshalYAML" {
		return len(fn.Params) > 1 && engine.Origin(call.Call.Args[0]) == fn.Params[1]
	}
	return !slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		if load, ok := arg.(*ssa.UnOp); ok {
			arg = load.X
		}
		element, ok := arg.(*ssa.Alloc)
		return ok && typeName(element.Type()) == "encoding/xml.StartElement" && changesName(element)
	})
}

// encodesAgain reports whether the encoder calls the method fn again for v: the type of v has this method, and v is the
// receiver, a copy of it, or a structure that embeds it.
func encodesAgain(v ssa.Value, fn *ssa.Function) bool {
	method := types.NewMethodSet(v.Type()).Lookup(fn.Signature.Recv().Pkg(), fn.Name())
	if method == nil || method.Obj() != fn.Object() {
		return false
	}
	return hasReceiver(v, fn.Params[0], map[ssa.Value]bool{})
}

// hasReceiver reports whether v is the receiver, an unchanged copy of it, or a new structure with an embedded receiver.
func hasReceiver(v ssa.Value, receiver *ssa.Parameter, seen map[ssa.Value]bool) bool {
	v = engine.Origin(v)
	if load, ok := v.(*ssa.UnOp); ok && v != receiver {
		v = engine.Origin(load.X)
	}
	if v == receiver {
		_, isPointer := receiver.Type().Underlying().(*types.Pointer)
		return !isPointer || !isChanged(receiver)
	}
	variable, ok := v.(*ssa.Alloc)
	if !ok || seen[variable] {
		return false
	}
	seen[variable] = true
	copied, embedded := false, false
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != variable || !hasReceiver(x.Val, receiver, seen) {
				return false
			}
			copied = true
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			embedded = embedded || ok && field.Embedded() && slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				store, ok := ref.(*ssa.Store)
				return ok && store.Addr == x && hasReceiver(store.Val, receiver, seen)
			})
		}
	}
	return copied && !isChanged(variable) || !copied && embedded
}

// isChanged reports whether the function can change a field of the structure behind pointer. The next call of the method
// can then be different, for example because a flag is set.
func isChanged(pointer ssa.Value) bool {
	return slices.ContainsFunc(*pointer.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case ssa.CallInstruction:
			return true // for example, a method with a pointer receiver
		case *ssa.FieldAddr:
			return isChanged(x) || slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				if load, ok := ref.(*ssa.UnOp); ok {
					return changesElement(load)
				}
				store, ok := ref.(*ssa.Store)
				return ok && store.Addr == x
			})
		}
		return false
	})
}

// changesName reports whether the method gives a different name to the XML element. The next call can then be different.
func changesName(element *ssa.Alloc) bool {
	return slices.ContainsFunc(*element.Referrers(), func(ref ssa.Instruction) bool {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		field, ok := engine.FieldVar(addr)
		return ok && field.Name() == "Name" && (isChanged(addr) || slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Addr == addr
		}))
	})
}

// changesElement reports whether the function stores to an element of the slice or the map list.
func changesElement(list ssa.Value) bool {
	return slices.ContainsFunc(*list.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.MapUpdate:
			return x.Map == list
		case *ssa.IndexAddr:
			return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				store, ok := ref.(*ssa.Store)
				return ok && store.Addr == x
			})
		}
		return false
	})
}
