package engine

import (
	"go/token"
	"go/types"
	"slices"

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

// origins tells where the function values of a package come from.
type origins struct {
	// calls holds the direct calls of each function. A function that the
	// code also uses as a value is in asValue.
	calls   map[*ssa.Function][]ssa.CallInstruction
	asValue map[*ssa.Function]bool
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
		fields:         make(map[FieldKey][]ssa.Value),
		exposedFields:  make(map[FieldKey]bool),
		globals:        make(map[*ssa.Global][]ssa.Value),
		exposedGlobals: make(map[*ssa.Global]bool),
	}
	funcs := p.Funcs
	if p.SSA != nil && p.SSA.Pkg != nil {
		if init := p.SSA.Pkg.Func("init"); init != nil {
			funcs = append(funcs[:len(funcs):len(funcs)], init)
		}
	}
	var operands []*ssa.Value // memory that the instructions share
	for _, fn := range funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				operands = instr.Operands(operands[:0])
				o.add(instr, operands)
			}
		}
	}
	p.origins = o
}

// add records the uses of functions and variables in instr, which has the given operands.
func (o *origins) add(instr ssa.Instruction, operands []*ssa.Value) {
	callInstr, _ := instr.(ssa.CallInstruction)
	if callInstr != nil {
		if direct := Declared(callInstr.Common().StaticCallee()); direct != nil {
			o.calls[direct] = append(o.calls[direct], callInstr)
		}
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
			o.asValue[Declared(x)] = true
		case *ssa.FieldAddr:
			key, ok := ResolveFieldKey(x)
			switch {
			case !ok:
			case store != nil && store.Addr == x:
				o.fields[key] = append(o.fields[key], store.Val)
			case load != nil && load.Op == token.MUL:
			default:
				if _, debug := instr.(*ssa.DebugRef); !debug {
					o.exposedFields[key] = true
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
		fn := Declared(mc.Fn.(*ssa.Function))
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

// ValuesOf returns each value that the code of the package gives to v: a parameter, or a load of a field or of a package
// variable. known is false if a different package can also give it a value, or if v is something else. A field or a variable
// can also have its zero value.
func (p *Program) ValuesOf(v ssa.Value) (values []ssa.Value, known bool) {
	p.originOnce.Do(p.indexOrigins)
	return p.valuesOf(v)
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

// CallsOf returns the calls of fn in the package. known is false if other code can also call fn, or if there is no call.
func (p *Program) CallsOf(fn *ssa.Function) (calls []ssa.CallInstruction, known bool) {
	p.originOnce.Do(p.indexOrigins)
	return p.callsOf(fn)
}

func (p *Program) callsOf(fn *ssa.Function) (calls []ssa.CallInstruction, known bool) {
	if p.origins.asValue[fn] {
		return nil, false
	}
	if fn.Parent() == nil {
		// A method can also implement an interface.
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj.Exported() || obj.Signature().Recv() != nil && p.calledByInterface(obj.Name()) {
			return nil, false
		}
	}
	return p.origins.calls[fn], len(p.origins.calls[fn]) > 0
}

// calledByInterface reports whether an interface of the package can have a
// method with the name.
func (p *Program) calledByInterface(name string) bool {
	p.scanDynamicTargets()
	return p.hasTypeParamIface || p.ifaceMethods[name]
}
