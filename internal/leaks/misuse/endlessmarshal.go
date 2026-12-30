package misuse

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// An encoder describes the functions that call one method of a value, such as MarshalJSON.
type encoder struct {
	owners []string // packages and receivers; a package can also be in a different folder
	names  []string
}

// encodes has the functions that call the method with the given name, if the value has this method.
var encodes = map[string]encoder{
	"MarshalJSON":   {append(jsonPackages, "(*encoding/json.Encoder)"), []string{"Marshal", "MarshalIndent", "Encode"}},
	"MarshalText":   {append(jsonPackages, "(*encoding/json.Encoder)"), []string{"Marshal", "MarshalIndent", "Encode"}},
	"UnmarshalJSON": {jsonPackages, []string{"Unmarshal"}},
	"MarshalBSON":   {[]string{"bson"}, []string{"Marshal"}},
	"UnmarshalBSON": {[]string{"bson"}, []string{"Unmarshal"}},
	"MarshalXML":    {[]string{"encoding/xml", "(*encoding/xml.Encoder)"}, []string{"Marshal", "MarshalIndent", "Encode", "EncodeElement"}},
	"UnmarshalXML":  {[]string{"(*encoding/xml.Decoder)"}, []string{"Decode", "DecodeElement"}},
	"UnmarshalYAML": {[]string{"(*gopkg.in/yaml.v3.Node)", "(*go.yaml.in/yaml/v3.Node)", "(*go.yaml.in/yaml/v4.Node)"}, []string{"Decode"}},
	"GobEncode":     {[]string{"(*encoding/gob.Encoder)"}, []string{"Encode"}},
	"String":        printers,
	"Error":         printers,
	"Is":            {[]string{"errors"}, []string{"Is"}},
	"As":            {[]string{"errors"}, []string{"As"}},
}

var printers = encoder{[]string{"fmt", "log", "(*log.Logger)"}, []string{
	"Sprint", "Sprintf", "Sprintln", "Errorf", "Append", "Appendf", "Appendln", "Fprint", "Fprintf", "Fprintln",
	"Print", "Printf", "Println", "Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln"}}

// overrides has the methods that a package calls in place of the method with the given name.
var overrides = map[string][]string{
	"MarshalText": {"MarshalJSON"},
	"String":      {"Error", "Format"},
	"Error":       {"Format"},
}

var jsonPackages = []string{"encoding/json", "go-json", "sonic"}

// Has reports whether fn is one of the functions.
func (e encoder) has(fn *types.Func) bool {
	if fn == nil || !slices.Contains(e.names, fn.Name()) {
		return false
	}
	owner, _ := engine.SplitName(fn.FullName())
	return slices.ContainsFunc(e.owners, func(o string) bool {
		folder, ok := strings.CutSuffix(owner, o)
		return ok && (folder == "" || strings.HasSuffix(folder, "/"))
	})
}

// CheckEndlessMarshals reports the functions that call themselves again without end. This can be a direct call; see
// checkSelfCalls. Or a method such as MarshalJSON gives its receiver to the encoder, which then calls the method again:
//
//	func (t *T) MarshalJSON() ([]byte, error) { return json.Marshal(t) }
func CheckEndlessMarshals(c *inspect.Checker) {
	checkSelfCalls(c)
	for _, fn := range c.Prog.Funcs {
		encoder, ok := encodes[fn.Name()]
		if c.Skip(fn.Pos()) || !ok || fn.Signature.Recv() == nil {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || !runsEncoder(call, fn, encoder) || endsInPanic(b) {
					continue
				}
				for _, arg := range encodedArgs(call, fn) {
					if value, ok := arg.(*ssa.MakeInterface); ok && encodesAgain(value.X, fn) {
						c.Emit(fn, report.RuleEndlessMarshal, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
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

// endsInPanic reports whether b ends in a panic. The author then already expects the end of the program.
func endsInPanic(b *ssa.BasicBlock) bool {
	_, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Panic)
	return ok
}

// runsEncoder reports whether call gives a value to the encoder. A decoder must get the data of the method. If it gets
// other data, for example a part of the data, the method can come to an end.
func runsEncoder(call *ssa.Call, fn *ssa.Function, encoder encoder) bool {
	if given, ok := engine.Origin(call.Call.Value).(*ssa.Parameter); ok && fn.Name() == "UnmarshalYAML" {
		return slices.Contains(fn.Params, given) // func(unmarshal func(any) error) error
	}
	callee := engine.CalleeOf(&call.Call)
	if !encoder.has(callee) {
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
		return ok && inspect.TypeIs(element.Type(), "encoding/xml.StartElement") && changesName(element)
	})
}

// encodedArgs returns the arguments of call for which the package calls the method fn. The package fmt calls String and Error
// only for a verb such as %v.
func encodedArgs(call *ssa.Call, fn *ssa.Function) []ssa.Value {
	hasForm := func(params int, result types.BasicInfo) bool { // the method can have a different purpose
		results := fn.Signature.Results()
		return fn.Signature.Params().Len() == params && results.Len() == 1 && inspect.IsBasic(results.At(0).Type(), result)
	}
	switch fn.Name() {
	case "Is", "As":
		if !hasForm(1, types.IsBoolean) {
			return nil
		}
		return call.Call.Args[:1]
	case "String", "Error":
		if !hasForm(0, types.IsString) {
			return nil
		}
		values, _ := inspect.VariadicArgs(&call.Call)
		if !strings.HasSuffix(strings.ToLower(engine.CalleeOf(&call.Call).Name()), "f") {
			return values
		}
		format, ok := inspect.StringConst(call.Call.Args[len(call.Call.Args)-2])
		verbs := inspect.FormatVerbs(format)
		if !ok || len(verbs) != len(values) || strings.ContainsAny(format, "*[") {
			return nil
		}
		var printed []ssa.Value
		for i, verb := range verbs {
			usesGoString := verb.Letter == 'v' && strings.Contains(format[verb.Start:verb.End], "#")
			if strings.IndexByte("vsqxXw", verb.Letter) >= 0 && !usesGoString {
				printed = append(printed, values[i])
			}
		}
		return printed
	}
	return call.Call.Args
}

// encodesAgain reports whether the encoder calls the method fn again for v: the type of v has this method, and v is the
// receiver, a copy of it, or a structure that embeds it.
func encodesAgain(v ssa.Value, fn *ssa.Function) bool {
	methods, pkg := types.NewMethodSet(v.Type()), fn.Signature.Recv().Pkg()
	method := methods.Lookup(pkg, fn.Name())
	if method == nil || method.Obj() != fn.Object() || slices.ContainsFunc(overrides[fn.Name()], func(name string) bool { return methods.Lookup(pkg, name) != nil }) {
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
