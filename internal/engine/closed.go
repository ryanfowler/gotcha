package engine

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// KnowsCallees reports whether Callees gives every function that call can
// invoke. The call graph covers one package only. Thus, its result for a
// dynamic call is complete only if no other package can supply the called
// value, such as through a parameter of an exported function or an exported
// field.
//
// Use it before a conclusion of the form "this call always does X".
func (p *Program) KnowsCallees(call ssa.CallInstruction) bool {
	common := call.Common()
	if common.StaticCallee() != nil {
		return true
	}
	p.originOnce.Do(p.indexOrigins)
	return p.madeHere(common.Value, make(map[ssa.Value]bool))
}

// VariableFuncs returns the functions that the package gives the package variable that call runs, also those of other packages, which Callees
// does not have. It returns nil if call runs something else. all is false if the package also gives the variable a value that is not the name
// of a function, such as nil or the result of a call. Use KnowsCallees to know that no other code gives the variable a function.
//
//	var now = time.Now
func (p *Program) VariableFuncs(call *ssa.CallCommon) (funcs []*ssa.Function, all bool) {
	load, ok := call.Value.(*ssa.UnOp)
	if !ok || call.IsInvoke() { // the variable of a method call has an object, and no function
		return nil, true
	}
	variable, ok := load.X.(*ssa.Global)
	if !ok {
		return nil, true
	}
	p.originOnce.Do(p.indexOrigins)
	all = true
	for _, value := range p.origins.globals[variable] {
		if fn := FuncValue(value); fn != nil {
			funcs = append(funcs, fn)
		} else {
			all = false
		}
	}
	return funcs, all
}

// origins tells where the function values of a package come from.
type origins struct {
	// calls holds the direct calls of each function. A function that the
	// code also uses as a value is in asValue.
	calls   map[*ssa.Function][]ssa.CallInstruction
	asValue map[*ssa.Function]bool
	// methodCalls holds the direct calls of a method through a value of it, as in run := s.run; run(), or through a method expression. They
	// possibly have no argument for the receiver.
	methodCalls map[*ssa.Function][]ssa.CallInstruction
	// fields and globals hold the stored values. A variable whose address
	// goes to other code is in exposed*.
	fields         map[FieldKey][]ssa.Value
	exposedFields  map[FieldKey]bool
	globals        map[*ssa.Global][]ssa.Value
	exposedGlobals map[*ssa.Global]bool
}

func (p *Program) indexOrigins() {
	o := origins{
		calls:          make(map[*ssa.Function][]ssa.CallInstruction),
		asValue:        make(map[*ssa.Function]bool),
		methodCalls:    make(map[*ssa.Function][]ssa.CallInstruction),
		fields:         make(map[FieldKey][]ssa.Value),
		exposedFields:  make(map[FieldKey]bool),
		globals:        make(map[*ssa.Global][]ssa.Value),
		exposedGlobals: make(map[*ssa.Global]bool),
	}
	funcs := p.withInit()
	var operands []*ssa.Value // memory that the instructions share
	for _, fn := range funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				operands = instr.Operands(operands[:0])
				o.add(instr, operands)
			}
		}
	}
	if p.SSA != nil && p.SSA.Pkg != nil {
		o.addLinked(p.SSA.Pkg, p.Linked)
	}
	p.origins = o
}

// addLinked records that code outside of the Go files calls these functions, and changes these variables; see Program.Linked.
func (o *origins) addLinked(pkg *ssa.Package, names []string) {
	for _, name := range names {
		name, ok := strings.CutPrefix(name, pkg.Pkg.Path()+".")
		if !ok {
			continue
		}
		switch x := pkg.Members[name].(type) {
		case *ssa.Function:
			o.asValue[x] = true
		case *ssa.Global:
			o.exposedGlobals[x] = true
		}
	}
}

// withInit returns the functions of the package, and also the function that gives the variables of the package their first values.
func (p *Program) withInit() []*ssa.Function {
	if p.SSA != nil && p.SSA.Pkg != nil {
		if init := p.SSA.Pkg.Func("init"); init != nil {
			return append(p.Funcs[:len(p.Funcs):len(p.Funcs)], init)
		}
	}
	return p.Funcs
}

// add records the uses of functions and variables in instr, which has the given operands.
func (o *origins) add(instr ssa.Instruction, operands []*ssa.Value) {
	callInstr, _ := instr.(ssa.CallInstruction)
	if callInstr != nil {
		if direct := callInstr.Common().StaticCallee(); direct != nil {
			o.calls[Declared(direct)] = append(o.calls[Declared(direct)], callInstr)
			if method := MethodOf(direct); method != direct {
				o.methodCalls[Declared(method)] = append(o.methodCalls[Declared(method)], callInstr)
			}
		}
	}
	if change, ok := instr.(*ssa.ChangeType); ok {
		o.addConversion(change)
	}
	mc, _ := instr.(*ssa.MakeClosure)
	store, _ := instr.(*ssa.Store)
	load, _ := instr.(*ssa.UnOp)
	for _, op := range operands {
		switch x := (*op).(type) {
		case *ssa.Function:
			if mc != nil && op == &mc.Fn {
				continue
			}
			if callInstr != nil && op == &callInstr.Common().Value {
				continue
			}
			o.asValue[Declared(MethodOf(x))] = true
		case *ssa.FieldAddr:
			key, ok := ResolveFieldKey(x)
			switch {
			case !ok:
			case store != nil && store.Addr == x:
				o.fields[key] = append(o.fields[key], store.Val)
			case load != nil && load.Op == token.MUL:
			default:
				if _, debug := instr.(*ssa.DebugRef); debug {
					continue
				}
				o.exposedFields[key] = true
				if fn := instr.Parent(); fn.Pkg != nil && slices.Contains(fn.Pkg.Pkg.Imports(), types.Unsafe) {
					o.exposeFields(x.X.Type()) // unsafe code can go from this field to the next one
				}
				if leavesTypes(instr) {
					o.exposeFields(x.X.Type())
				}
			}
		case *ssa.Global:
			switch {
			case store != nil && store.Addr == x:
				o.globals[x] = append(o.globals[x], store.Val)
			case load != nil && load.Op == token.MUL:
			default:
				if _, debug := instr.(*ssa.DebugRef); !debug {
					o.exposedGlobals[x] = true
				}
			}
		}
	}
	// A closure is called directly if the call uses its MakeClosure only as the callee.
	if mc != nil {
		fn := Declared(MethodOf(mc.Fn.(*ssa.Function)))
		for _, ref := range *mc.Referrers() {
			if call, ok := ref.(ssa.CallInstruction); ok && call.Common().Value == mc && !slices.Contains(call.Common().Args, ssa.Value(mc)) {
				continue
			}
			if _, ok := ref.(*ssa.DebugRef); !ok {
				o.asValue[fn] = true
			}
		}
	}
}

// isValue reports whether the code uses fn as a value, also if it only calls the value of a method.
func (o *origins) isValue(fn *ssa.Function) bool { return o.asValue[fn] || len(o.methodCalls[fn]) > 0 }

// MethodOf returns the method that fn calls if the compiler made fn for a method value such as c.enable, or for a method expression such as
// (*Cfg).enable. For a different function, and for a method of an interface, it returns fn.
func MethodOf(fn *ssa.Function) *ssa.Function {
	if !strings.HasPrefix(fn.Synthetic, "bound method") && !strings.HasPrefix(fn.Synthetic, "thunk for") {
		return fn
	}
	if obj, ok := fn.Object().(*types.Func); ok {
		if method := fn.Prog.FuncValue(obj); method != nil {
			return method
		}
	}
	return fn
}

// addConversion records that the fields of a struct also get their values through another type, as in worker(options).
func (o *origins) addConversion(change *ssa.ChangeType) {
	o.exposeFields(change.Type())
	o.exposeFields(change.X.Type())
}

// exposeFields records that code gives the fields of the struct t values that the search does not see.
func (o *origins) exposeFields(t types.Type) {
	named, ok := types.Unalias(Deref(t)).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return
	}
	if st, ok := named.Underlying().(*types.Struct); ok {
		for field := range st.Fields() {
			o.exposedFields[FieldKey{PkgPath: named.Obj().Pkg().Path(), TypeName: named.Obj().Name(), FieldName: field.Name()}] = true
		}
	}
}

// madeHere reports whether the code of the package makes each function or
// interface value that v can hold. seen holds the values that the search
// already examined: a cycle adds no other value, and one false result ends the
// search. Its size limits the total work of a query, and not only the depth:
// the values can fan out through each call, field, and result of the package.
func (p *Program) madeHere(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	if len(seen) > MaxSteps {
		return false
	}
	seen[v] = true
	all := func(values []ssa.Value) bool {
		for _, x := range values {
			if !p.madeHere(x, seen) {
				return false
			}
		}
		return true
	}
	switch x := v.(type) {
	case *ssa.Function, *ssa.MakeClosure, *ssa.Const:
		return true
	case *ssa.MakeInterface:
		// The call graph does not have the methods of a type of another package, such as
		// *os.File.
		return p.typeMadeHere(x.X.Type(), make(map[types.Type]bool))
	case *ssa.ChangeType:
		return p.madeHere(x.X, seen)
	case *ssa.ChangeInterface:
		return p.madeHere(x.X, seen)
	case *ssa.Phi:
		return all(x.Edges)
	case *ssa.FreeVar:
		val, ok := CapturedValue(x)
		return ok && p.madeHere(val, seen)
	case *ssa.Parameter:
		values, known := p.valuesOf(x)
		return known && all(values)
	case *ssa.Call:
		return p.resultMadeHere(x, 0, seen)
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && p.resultMadeHere(call, x.Index, seen)
	case *ssa.UnOp:
		if !isLoad(x) {
			return false
		}
		switch x.X.(type) {
		case *ssa.FieldAddr, *ssa.Global:
			values, known := p.valuesOf(x)
			return known && all(values)
		}
		val, ok := SoleValue(x.X)
		return ok && p.madeHere(val, seen)
	}
	return false
}

// typeMadeHere reports whether every method that t can supply belongs to this package.
func (p *Program) typeMadeHere(t types.Type, seen map[types.Type]bool) bool {
	t = types.Unalias(t)
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	if seen[t] {
		return true
	}
	seen[t] = true
	switch u := t.(type) {
	case *types.Named:
		if iface, ok := u.Underlying().(*types.Interface); ok {
			return iface.NumMethods() == 0
		}
		if p.SSA == nil || p.SSA.Pkg == nil || u.Obj().Pkg() != p.SSA.Pkg.Pkg {
			return false
		}
		if st, ok := u.Underlying().(*types.Struct); ok {
			return p.typeMadeHere(st, seen)
		}
		return true
	case *types.TypeParam:
		return false
	case *types.Interface:
		return u.NumMethods() == 0
	case *types.Struct:
		for i := range u.NumFields() {
			f := u.Field(i)
			if f.Embedded() && !p.typeMadeHere(f.Type(), seen) {
				return false
			}
		}
		return true
	default:
		return true
	}
}

// resultMadeHere reports whether the package makes each value that the call
// can give as the result with the index.
func (p *Program) resultMadeHere(call *ssa.Call, index int, seen map[ssa.Value]bool) bool {
	fn := call.Call.StaticCallee()
	if fn == nil || len(fn.Blocks) == 0 || p.SSA == nil || fn.Package() != p.SSA.Pkg {
		return false
	}
	for _, b := range fn.Blocks {
		ret, ok := lastInstr(b).(*ssa.Return)
		if ok && (index >= len(ret.Results) || !p.returnMadeHere(ret.Results[index], seen)) {
			return false
		}
	}
	return true
}

// returnMadeHere is madeHere for an operand of a return statement. A function
// with deferred calls keeps its results in variables, and the return loads
// them. ReturnedValue is not sufficient here: a deferred function can replace
// the value, and the block that runs after a recovered panic returns any value
// that the variable had. Thus the package must make each value that the code
// stores in the variable.
func (p *Program) returnMadeHere(v ssa.Value, seen map[ssa.Value]bool) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || !isLoad(load) {
		return p.madeHere(v, seen)
	}
	cell, ok := load.X.(*ssa.Alloc)
	if !ok {
		return p.madeHere(v, seen)
	}
	var stores []*ssa.Store
	if !collectStores(cell, &stores) {
		return false
	}
	for _, store := range stores {
		if !p.madeHere(store.Val, seen) {
			return false
		}
	}
	return true
}

// ownsField reports whether only this package can name the field.
func (p *Program) ownsField(addr *ssa.FieldAddr, key FieldKey) bool {
	st, ok := structOf(addr.X.Type())
	if !ok || p.SSA == nil || p.SSA.Pkg == nil {
		return false
	}
	return key.PkgPath == p.SSA.Pkg.Pkg.Path() && !st.Field(addr.Field).Exported()
}

// ValuesOf returns the values that the code of the package gives to v: a parameter, or a load of a field or of a package
// variable. known is false if there can be other values, or if v is something else. A field or a variable
// can also have its zero value.
func (p *Program) ValuesOf(v ssa.Value) (values []ssa.Value, known bool) {
	p.originOnce.Do(p.indexOrigins)
	return p.valuesOf(v)
}

// KnowsValues reports whether ValuesOf returns each value of v, also if code copies a complete struct, or gives it to other code.
func (p *Program) KnowsValues(v ssa.Value) bool {
	if _, known := p.ValuesOf(v); !known {
		return false
	}
	if load, ok := v.(*ssa.UnOp); ok {
		switch addr := load.X.(type) {
		case *ssa.Global:
			basic, ok := v.Type().Underlying().(*types.Basic)
			return !ok || basic.Info()&types.IsString == 0 // the linker can set a text with the flag -X
		case *ssa.FieldAddr:
			return !p.isOpen(Deref(addr.X.Type()))
		}
	}
	return true
}

func (p *Program) valuesOf(v ssa.Value) (values []ssa.Value, known bool) {
	switch x := v.(type) {
	case *ssa.Parameter:
		return p.argumentsOf(x)
	case *ssa.UnOp:
		if !isLoad(x) {
			return nil, false
		}
		switch addr := x.X.(type) {
		case *ssa.FieldAddr:
			key, ok := ResolveFieldKey(addr)
			return p.origins.fields[key], ok && p.ownsField(addr, key) && !p.origins.exposedFields[key]
		case *ssa.Global:
			obj := addr.Object()
			return p.origins.globals[addr], obj != nil && !obj.Exported() && p.SSA != nil && addr.Pkg == p.SSA.Pkg && !p.origins.exposedGlobals[addr]
		}
	}
	return nil, false
}

// argumentsOf returns each argument that param can receive, if the package has each call of its function.
func (p *Program) argumentsOf(param *ssa.Parameter) (args []ssa.Value, known bool) {
	fn := param.Parent()
	calls, known := p.callsOf(fn)
	i := slices.Index(fn.Params, param)
	for _, call := range calls {
		if len(call.Common().Args) != len(fn.Params) {
			return nil, false
		}
		args = append(args, call.Common().Args[i])
	}
	return args, known
}

// CallsOf returns the direct calls of fn in the package. known is false if other code can also call fn, or if there is no call.
func (p *Program) CallsOf(fn *ssa.Function) (calls []ssa.CallInstruction, known bool) {
	p.originOnce.Do(p.indexOrigins)
	return p.callsOf(fn)
}

func (p *Program) callsOf(fn *ssa.Function) (calls []ssa.CallInstruction, known bool) {
	calls = p.origins.calls[fn]
	if p.origins.isValue(fn) {
		return calls, false
	}
	if fn.Parent() == nil {
		// A method can also implement an interface.
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj.Exported() || obj.Signature().Recv() != nil && p.CalledByInterface(obj.Name()) {
			return calls, false
		}
	}
	return calls, len(calls) > 0
}

// CallsInMain is CallsOf for a function of a main package. No other package can import it, so other code can call an exported function only
// as a value or through an interface. The calls of a method value have no argument for the receiver.
func (p *Program) CallsInMain(fn *ssa.Function) (calls []ssa.CallInstruction, known bool) {
	calls, known = p.CallsOf(fn)
	calls = append(slices.Clip(calls), p.origins.methodCalls[fn]...)
	if known || p.origins.asValue[fn] || fn.Parent() != nil {
		return calls, known
	}
	obj, ok := fn.Object().(*types.Func)
	p.scanDynamicTargets()
	return calls, len(calls) > 0 && ok && (obj.Signature().Recv() == nil || !p.hasTypeParamIface && !p.usedMethods[obj.Name()])
}

// IsUnused reports whether no code can call fn: it is not exported, and the package has neither a call nor another use of it.
func (p *Program) IsUnused(fn *ssa.Function) bool {
	calls, _ := p.CallsOf(fn)
	if len(calls) > 0 || p.origins.isValue(fn) || fn.Name() == "main" || strings.HasPrefix(fn.Name(), "init") {
		return false
	}
	if fn.Parent() != nil {
		return true
	}
	obj, ok := fn.Object().(*types.Func)
	return ok && !obj.Exported() && (obj.Signature().Recv() == nil || !p.CalledByInterface(obj.Name()))
}

// CalledByInterface reports whether a call through an interface can run a method of the package that has the name and is not exported. Only
// the package can make this call, but a different package can convert the object to the interface.
func (p *Program) CalledByInterface(name string) bool {
	p.scanDynamicTargets()
	return p.invokedMethods[name]
}

// Settled returns the result of cond, if the code of the package gives each variable in it only constants with which cond always has
// this result:
//
//	s := &server{debug: false} // no other code sets the field
//	...
//	if s.debug { // always false
func (p *Program) Settled(cond ssa.Value) (holds, known bool) {
	cond, isTrue := PeelNot(cond, true)
	test := func(v constant.Value) (holds, known bool) {
		return v != nil && v.Kind() == constant.Bool && constant.BoolVal(v), v != nil && v.Kind() == constant.Bool
	}
	if x, ok := cond.(*ssa.BinOp); ok {
		value, limit, op := x.X, x.Y, x.Op
		if _, ok := value.(*ssa.Const); ok {
			value, limit, op = limit, value, FlipComparison(op)
		}
		k, ok := limit.(*ssa.Const)
		if !ok || !isComparisonOp(op) {
			return false, false
		}
		cond = value
		test = func(v constant.Value) (holds, known bool) {
			if v == nil || k.Value == nil { // nil is equal only to nil
				return op == token.EQL, v == nil && k.Value == nil && (op == token.EQL || op == token.NEQ)
			}
			if v.Kind() != k.Value.Kind() {
				return false, false
			}
			return constant.Compare(v, op, k.Value), true
		}
	}
	if load, ok := cond.(*ssa.UnOp); !ok || !isLoad(load) {
		return false, false // the outcomes of the function examine the other values
	}
	var values []constant.Value
	if !p.constantsOf(cond, &values, make(map[ssa.Value]bool)) {
		return false, false
	}
	for i, v := range values {
		result, ok := test(v)
		if !ok || i > 0 && result != holds {
			return false, false
		}
		holds = result
	}
	return holds == isTrue, len(values) > 0
}

// constantsOf adds the constants that v can be to values, with nil for the constant nil. It returns false if v can be something else.
func (p *Program) constantsOf(v ssa.Value, values *[]constant.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	seen[v] = true
	if k, ok := v.(*ssa.Const); ok {
		*values = append(*values, k.Value)
		return k.Value != nil || k.IsNil()
	}
	given, _ := p.ValuesOf(v)
	if !p.KnowsValues(v) || len(seen) > MaxSteps {
		return false
	}
	if _, ok := v.(*ssa.UnOp); ok {
		basic, isBasic := v.Type().Underlying().(*types.Basic)
		zero := ssa.NewConst(nil, v.Type()) // before the first store, or without one
		if isBasic {
			switch {
			case basic.Info()&types.IsBoolean != 0:
				zero = ssa.NewConst(constant.MakeBool(false), v.Type())
			case basic.Info()&types.IsString != 0:
				zero = ssa.NewConst(constant.MakeString(""), v.Type())
			case basic.Info()&types.IsInteger != 0:
				zero = ssa.NewConst(constant.MakeInt64(0), v.Type())
			default:
				return false
			}
		}
		given = append([]ssa.Value{zero}, given...)
	}
	for _, value := range given {
		if !p.constantsOf(value, values, seen) {
			return false
		}
	}
	return true
}
