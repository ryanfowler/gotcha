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
							"the encoder calls "+fn.Name()+" for this value, and this method gives it the same value again, until the stack overflows; convert the receiver to a type without methods, as in type plain T",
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
	return true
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
	if v == receiver {
		return true
	}
	if load, ok := v.(*ssa.UnOp); ok {
		v = engine.Origin(load.X)
		if v == receiver {
			return true
		}
	}
	variable, ok := v.(*ssa.Alloc)
	if !ok || seen[variable] {
		return false
	}
	seen[variable] = true
	copied, embedded, changed := false, false, false
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != variable || !hasReceiver(x.Val, receiver, seen) {
				return false
			}
			copied = true
		case ssa.CallInstruction:
			changed = true // for example, a method with a pointer receiver
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			for _, ref := range *x.Referrers() {
				if load, isLoad := ref.(*ssa.UnOp); isLoad && changesElement(load) {
					changed = true
				}
				if store, isStore := ref.(*ssa.Store); isStore && store.Addr == x {
					changed = true
					embedded = embedded || ok && field.Embedded() && hasReceiver(store.Val, receiver, seen)
				}
			}
		}
	}
	// If the code changes a field of the copy, the next call of the method can be different.
	return copied && !changed || !copied && embedded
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
