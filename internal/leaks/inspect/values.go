package inspect

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func IsConst(v ssa.Value) bool {
	_, ok := v.(*ssa.Const)
	return ok
}

func Unconverted(v ssa.Value) ssa.Value {
	for {
		convert, ok := v.(*ssa.Convert)
		if !ok {
			return v
		}
		v = convert.X
	}
}

// InMemory reports whether call makes a reader of data in memory, and the data is not always empty.
func InMemory(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return false
	}
	switch callee.String() {
	case "bytes.NewReader", "bytes.NewBuffer", "bytes.NewBufferString", "strings.NewReader":
		data, ok := Unconverted(call.Call.Args[0]).(*ssa.Const)
		return !ok || !data.IsNil() && data.Value != nil && constant.StringVal(data.Value) != ""
	}
	return false
}

// SourceName returns the name of the variable or field that v comes from, or an empty text. A number with
// its own type, such as the duration of a configuration file, has its own unit, so it gives an empty text.
func SourceName(v ssa.Value) string {
	if _, ok := types.Unalias(v.Type()).(*types.Named); ok {
		return ""
	}
	return VariableName(v)
}

// VariableName returns the name of the variable or field that v comes from, or an empty text.
func VariableName(v ssa.Value) string {
	switch x := v.(type) {
	case *ssa.Convert:
		return SourceName(x.X)
	case *ssa.ChangeType:
		return SourceName(x.X)
	case *ssa.Parameter:
		return x.Name()
	case *ssa.Global:
		return x.Name()
	case *ssa.Alloc:
		return x.Comment
	case *ssa.Phi:
		return x.Comment
	case *ssa.FreeVar:
		return x.Name()
	case *ssa.FieldAddr:
		if field, ok := engine.FieldVar(x); ok {
			return field.Name()
		}
	case *ssa.Field:
		return x.X.Type().Underlying().(*types.Struct).Field(x.Field).Name()
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return VariableName(x.X)
		}
	}
	return ""
}

func IsGo(instr ssa.Instruction) bool { _, ok := instr.(*ssa.Go); return ok }

// ContextValue is like origin. It also follows a variable that the function sets again, as
// in g, ctx := errgroup.WithContext(ctx), to the last value before the use.
func ContextValue(v ssa.Value) ssa.Value {
	for range MaxContextDepth {
		v = engine.Origin(v)
		load, ok := v.(*ssa.UnOp)
		if !ok || load.Op != token.MUL {
			break
		}
		last := LastStore(load)
		if last == nil {
			break
		}
		v = last.Val
	}
	return v
}

// LastStore returns the store that gives a local variable the value that load reads. It
// returns nil if other stores can be the last one.
func LastStore(load *ssa.UnOp) *ssa.Store {
	cell, ok := load.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	var stores []*ssa.Store
	for _, ref := range *cell.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != cell {
				return nil
			}
			stores = append(stores, x)
		case *ssa.MakeClosure:
			fn := x.Fn.(*ssa.Function)
			for i, binding := range x.Bindings {
				if binding == cell && Changes(fn, fn.FreeVars[i]) {
					return nil
				}
			}
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			return nil
		}
	}
	isStore := func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && store.Addr == cell
	}
	var last *ssa.Store
	for _, store := range stores {
		if engine.Reaches(store, load, isStore, nil) {
			if last != nil {
				return nil
			}
			last = store
		}
	}
	return last
}

// ReplacedBetween reports whether a call between end and instr can replace the object or the
// field from which the function reads ctx.
func ReplacedBetween(ctx ssa.Value, end, instr ssa.Instruction) bool {
	var replaces func(call *ssa.CallCommon) bool
	switch x := ctx.(type) {
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		replaces = func(call *ssa.CallCommon) bool { return SetsField(call.StaticCallee(), field, 0) }
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if callee == nil || callee.Name() != "Context" || engine.FuncIs(callee, "(*net/http.Request).Context") {
			return false
		}
		replaces = func(call *ssa.CallCommon) bool {
			other := engine.CalleeOf(call)
			return other != nil && other != callee && sameReceiver(call, &x.Call)
		}
	default:
		return false
	}
	return slices.ContainsFunc(instr.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(between ssa.Instruction) bool {
			call, ok := between.(*ssa.Call)
			return ok && between != instr && replaces(&call.Call) && (between == end || engine.MayPrecede(end, between, nil)) && engine.MayPrecede(between, instr, nil)
		})
	})
}

// sameReceiver reports whether a and b are calls of methods of one object.
func sameReceiver(a, b *ssa.CallCommon) bool {
	receiver := func(call *ssa.CallCommon) ssa.Value {
		if call.IsInvoke() {
			return call.Value
		}
		if call.Signature().Recv() == nil {
			return nil
		}
		return call.Args[0]
	}
	x, y := receiver(a), receiver(b)
	return x != nil && y != nil && SameOrigin(engine.Origin(x), engine.Origin(y))
}

// MaxCallDepth is the number of calls that a search in the code of other functions follows.
const MaxCallDepth = 3

// SetsField reports whether fn, or a function that it calls, stores a value in the given
// field of some object.
func SetsField(fn *ssa.Function, field *ssa.FieldAddr, depth int) bool {
	if fn == nil || depth == MaxCallDepth {
		return false
	}
	want, _ := engine.FieldVar(field)
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Store:
				addr, ok := x.Addr.(*ssa.FieldAddr)
				if !ok {
					return false
				}
				v, ok := engine.FieldVar(addr)
				return ok && v == want
			case *ssa.Call:
				return SetsField(x.Call.StaticCallee(), field, depth+1)
			}
			return false
		})
	})
}

// StoredIn returns the values that the code writes directly to addr, which must be
// the address of a local variable or a field.
func StoredIn(addr ssa.Value) (values []ssa.Value) {
	for _, ref := range *addr.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == addr {
			values = append(values, store.Val)
		}
	}
	return values
}

// BeforeInterface returns the value that v had before its conversion to a different interface type.
func BeforeInterface(v ssa.Value) ssa.Value {
	if x, ok := v.(*ssa.ChangeInterface); ok {
		return x.X
	}
	return v
}

// CopiedLiteral returns the literal that store copies to a variable, as in user := User{Name: name}. It returns nil for a
// different value.
func CopiedLiteral(store *ssa.Store) *ssa.Alloc {
	load, ok := store.Val.(*ssa.UnOp)
	if !ok {
		return nil
	}
	literal, _ := load.X.(*ssa.Alloc)
	if literal == nil || literal.Comment != "complit" {
		return nil
	}
	return literal
}

// HasMethod reports whether t has one of the exported methods.
func HasMethod(t types.Type, names ...string) bool {
	methods := types.NewMethodSet(t)
	return slices.ContainsFunc(names, func(name string) bool { return methods.Lookup(nil, name) != nil })
}

func IsBuffer(t types.Type) bool {
	name := Pointee(t)
	return name == "bytes.Buffer" || name == "strings.Builder"
}

// StringConst returns the value of a constant string.
func StringConst(v ssa.Value) (string, bool) {
	k, ok := v.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(k.Value), true
}

// IsStatus reports whether f shows that the status of a response is one of the given numbers.
func (f Fact) IsStatus(statuses ...int) bool {
	test, _ := f.statusTest()
	return f.IsOneStatus() && slices.ContainsFunc(statuses, func(status int) bool { return test.number == fmt.Sprintf("%d:int", status) })
}

// IsOneStatus reports whether f shows that the status of a response is one given number, such as 404.
func (f Fact) IsOneStatus() bool {
	test, ok := f.statusTest()
	return ok && f.op == token.EQL && f.Holds && test.divisor == "" && !fromCheckingClient(test.resp)
}

// IsEmpty reports whether f shows that a slice, a map, or a string has the length 0.
func (f Fact) IsEmpty() bool {
	call, ok := f.X.(*ssa.Call)
	if !ok || !f.Holds {
		return false
	}
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	if !ok || builtin.Name() != "len" {
		return false
	}
	number, ok := f.Y.(*ssa.Const)
	if !ok {
		return false
	}
	return f.op == token.EQL && number.Int64() == 0 || f.op == token.LSS && number.Int64() == 1
}

// ArgsOf returns the arguments of call. The elements of a variadic argument are arguments too.
// The result has the value of an argument before its conversion to an interface such as any.
func ArgsOf(call *ssa.CallCommon) []ssa.Value {
	args := slices.Clone(call.Args)
	if call.Signature().Variadic() && len(args) > 0 {
		last := args[len(args)-1]
		args = args[:len(args)-1]
		if slice, ok := last.(*ssa.Slice); ok {
			args = append(args, ElementsOf(slice)...)
		}
	}
	for i, arg := range args {
		switch x := arg.(type) {
		case *ssa.ChangeInterface:
			args[i] = x.X
		case *ssa.MakeInterface:
			args[i] = x.X
		}
	}
	return args
}

// ElementsOf returns the elements of the array that slice refers to. It returns nil if they are not
// known, for example because the slice has only a part of the array.
func ElementsOf(slice *ssa.Slice) []ssa.Value {
	array, ok := slice.X.(*ssa.Alloc)
	if !ok || slice.Low != nil || slice.High != nil || slice.Max != nil {
		return nil
	}
	elements := make(map[int64]ssa.Value)
	for _, ref := range *array.Referrers() {
		element, ok := ref.(*ssa.IndexAddr)
		if !ok {
			continue
		}
		index, ok := element.Index.(*ssa.Const)
		if !ok {
			return nil
		}
		for _, ref := range *element.Referrers() {
			store, ok := ref.(*ssa.Store)
			if !ok || store.Addr != element || elements[index.Int64()] != nil {
				return nil
			}
			elements[index.Int64()] = store.Val
		}
	}
	list := make([]ssa.Value, len(elements))
	for i := range list {
		if list[i] = elements[int64(i)]; list[i] == nil {
			return nil
		}
	}
	return list
}

// PipeWriter is the writer of an io.Pipe. A read from the pipe returns only if the writer writes data or closes the
// pipe.
var PipeWriter = &Resource{ID: "pipeWriter", Name: "pipe writer", Releases: []string{"Close", "CloseWithError"}}

// A formatVerb is a verb of a format string, such as %-5d.
type formatVerb struct {
	Start, End int // the indexes of the character % and of the character after the verb
	Letter     byte
}

// FormatVerbs returns the verbs of format, without %%.
func FormatVerbs(format string) (verbs []formatVerb) {
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		start := i
		for i++; i < len(format) && format[i] != '%' && !strings.Contains(Letters, format[i:i+1]); i++ {
		}
		if i < len(format) && format[i] != '%' {
			verbs = append(verbs, formatVerb{start, i + 1, format[i]})
		}
	}
	return verbs
}

func IsBytes(t types.Type) bool {
	s, ok := t.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	elem, ok := s.Elem().Underlying().(*types.Basic)
	return ok && elem.Kind() == types.Byte
}

// ResultsOf returns the result i of a call with more than one result.
func ResultsOf(call *ssa.Call, i int) (results []ssa.Value) {
	for _, ref := range *call.Referrers() {
		if result, ok := ref.(*ssa.Extract); ok && result.Index == i {
			results = append(results, result)
		}
	}
	return results
}

// CreationOf returns the instruction that makes the local variable with the given address, or nil.
func CreationOf(addr ssa.Value) ssa.Instruction {
	if made, ok := addr.(*ssa.Alloc); ok {
		return made
	}
	return nil
}

// MaxTextSteps is the number of steps that isExternal follows.
const MaxTextSteps = 6

// MadeFrom follows a reader to the value from which the code makes the interface value.
func MadeFrom(reader ssa.Value) ssa.Value {
	from := engine.Origin(reader)
	for {
		switch x := from.(type) {
		case *ssa.ChangeInterface:
			from = engine.Origin(x.X)
		case *ssa.MakeInterface:
			from = engine.Origin(x.X)
		default:
			return from
		}
	}
}

// NameOf returns the name of the variable or the function that gives a reader, or "".
func NameOf(v ssa.Value) string {
	switch v := v.(type) {
	case *ssa.Parameter:
		return v.Name()
	case *ssa.Global:
		if v.Pkg != nil && v.Pkg.Pkg.Name() == "rand" {
			return "rand." + v.Name()
		}
		return v.Name()
	case *ssa.UnOp:
		if field, ok := v.X.(*ssa.FieldAddr); ok {
			if f, ok := engine.FieldVar(field); ok {
				return f.Name()
			}
		}
		return NameOf(v.X)
	case *ssa.Extract:
		return NameOf(v.Tuple)
	case *ssa.Call:
		if callee := engine.CalleeOf(&v.Call); callee != nil {
			return callee.FullName()
		}
	}
	return ""
}

// IntConst returns the value of a constant that is an integer. The constant can have a floating-point type.
func IntConst(v ssa.Value) (value int64, ok bool) {
	k, isConst := v.(*ssa.Const)
	if !isConst || k.Value == nil {
		return 0, false
	}
	return constant.Int64Val(constant.ToInt(k.Value))
}

// ChannelName returns the name of the variable or the field that has the channel, or "".
func ChannelName(ch ssa.Value) string {
	if load, ok := ch.(*ssa.UnOp); ok && load.Op == token.MUL {
		switch variable := load.X.(type) {
		case *ssa.Alloc:
			return variable.Comment
		case *ssa.FreeVar:
			return variable.Name()
		}
	}
	return NameOf(ch)
}

// ContextOfDone returns the context whose method Done gives ch, or nil.
func ContextOfDone(ch ssa.Value) ssa.Value {
	call, ok := ContextValue(ch).(*ssa.Call)
	if !ok || !call.Call.IsInvoke() || call.Call.Method.Name() != "Done" || !engine.TypeIs(call.Call.Value.Type(), "context.Context") {
		return nil
	}
	return ContextValue(call.Call.Value)
}

// DependsOn reports whether the function calculates v from a value for which is reports true.
func DependsOn(v ssa.Value, is func(ssa.Value) bool) bool {
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if is(v) {
			return true
		}
		instr, ok := v.(ssa.Instruction)
		if !ok || seen[v] {
			return false
		}
		seen[v] = true
		return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool { return *operand != nil && visit(*operand) })
	}
	return visit(v)
}

// SameStorage reports whether the addresses a and b are those of one variable, or of one field
// of a type. The objects can be different.
func SameStorage(a, b ssa.Value) bool {
	f, ok := a.(*ssa.FieldAddr)
	g, ok2 := b.(*ssa.FieldAddr)
	if !ok || !ok2 {
		return a == b
	}
	v, ok := engine.FieldVar(f)
	w, ok2 := engine.FieldVar(g)
	return ok && ok2 && v == w
}

// UsesOfObject returns the instructions that use the value v, also through a local variable that
// has only this value.
func UsesOfObject(v ssa.Value) []ssa.Instruction {
	return usesOfObjectSeen(v, nil)
}

func usesOfObjectSeen(v ssa.Value, seen map[ssa.Value]bool) (uses []ssa.Instruction) {
	if v.Referrers() == nil || seen[v] {
		return nil // a constant, for example nil, or already visited
	}
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			continue
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			if !ok || x.Val != v {
				break
			}
			if value, ok := engine.SoleValue(variable); !ok || value != v {
				break
			}
			if seen == nil {
				seen = make(map[ssa.Value]bool)
			}
			seen[v] = true
			for _, load := range *variable.Referrers() {
				switch load := load.(type) {
				case *ssa.UnOp:
					uses = append(uses, usesOfObjectSeen(load, seen)...)
				case *ssa.DebugRef:
				case *ssa.Store:
				default:
					uses = append(uses, load) // for example, a closure
				}
			}
			continue
		}
		uses = append(uses, ref)
	}
	return uses
}

// InitialValue returns the value that the declaration of a package variable gives it. It returns nil if a different
// statement of the package can replace this value.
func (c *Checker) InitialValue(variable *ssa.Global) ssa.Value {
	if c.initialValues == nil {
		c.initialValues = make(map[*ssa.Global]ssa.Value)
		visit := func(instr ssa.Instruction) bool {
			if store, ok := instr.(*ssa.Store); ok {
				if global, ok := store.Addr.(*ssa.Global); ok {
					value := store.Val
					if _, again := c.initialValues[global]; again || store.Parent().Synthetic != "package initializer" {
						value = nil
					}
					c.initialValues[global] = value
				}
			}
			return false
		}
		for _, fn := range c.FuncsAndInit() {
			engine.AnyInstr(fn, visit)
		}
	}
	return c.initialValues[variable]
}

// PathOf returns a text that is the same for two reads of one variable or field, such as s.done.
func PathOf(v ssa.Value) string {
	switch x := engine.Origin(v).(type) {
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return PathOf(x.X)
		}
	case *ssa.FieldAddr:
		if field, ok := engine.FieldVar(x); ok {
			return PathOf(x.X) + "." + field.Name()
		}
	case *ssa.Call:
		if callee := engine.CalleeOf(&x.Call); callee != nil {
			return callee.FullName()
		}
	case *ssa.Global:
		return x.String()
	}
	v = engine.Origin(v)
	return fmt.Sprint(v.Parent(), ".", v.Name())
}

// VariadicArgs returns the arguments for the variadic parameter of call. ok is false if their number is not known, or if
// the function has no such parameter.
func VariadicArgs(call *ssa.CallCommon) (args []ssa.Value, ok bool) {
	if !call.Signature().Variadic() {
		return nil, false
	}
	last := call.Args[len(call.Args)-1]
	if engine.IsNilConst(last) {
		return nil, true
	}
	slice, ok := last.(*ssa.Slice)
	if !ok {
		return nil, false
	}
	args = ElementsOf(slice)
	return args, args != nil
}

// VariadicCall returns the call that gets the value that instr stores as one of its variadic arguments.
func VariadicCall(instr ssa.Instruction) *ssa.Call {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return nil
	}
	element, ok := store.Addr.(*ssa.IndexAddr)
	if !ok {
		return nil
	}
	array, ok := element.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	for _, ref := range *array.Referrers() {
		if slice, ok := ref.(*ssa.Slice); ok && len(*slice.Referrers()) == 1 {
			call, _ := (*slice.Referrers())[0].(*ssa.Call)
			return call
		}
	}
	return nil
}

// ConstantKey returns the first constant text in the arguments of call.
func ConstantKey(call *ssa.Call) string {
	for _, arg := range call.Call.Args {
		if text, ok := StringConst(arg); ok {
			return text
		}
	}
	return ""
}

// ArgumentOf returns the argument of call for the parameter of the callee with the given index, which does not count the
// receiver.
func ArgumentOf(call *ssa.Call, param int) ssa.Value {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil {
		return nil
	}
	if i := len(call.Call.Args) - callee.Signature().Params().Len() + param; i >= 0 && i < len(call.Call.Args) {
		return call.Call.Args[i]
	}
	return nil
}

// IsTextList reports whether t is []string.
func IsTextList(t types.Type) bool {
	slice, ok := t.Underlying().(*types.Slice)
	return ok && IsString(slice.Elem())
}

// ReadsOwnJSON reports whether a method of the program reads the values of type t from JSON.
func ReadsOwnJSON(t types.Type) bool {
	if _, isPointer := t.Underlying().(*types.Pointer); !isPointer {
		t = types.NewPointer(t)
	}
	return HasMethod(t, "UnmarshalJSON")
}
