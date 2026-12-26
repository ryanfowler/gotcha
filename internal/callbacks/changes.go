package callbacks

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// changes holds the places in the memory that the goroutines of a package change, or the loops that start them. An object from
// such a place is possibly for one run only, such as sessions[id]. The places are:
//
//   - a field (engine.FieldKey) or a package variable (*ssa.Global)
//   - the elements of all the lists and maps of one type (element)
//   - all the variables of one type that the code changes through a pointer (pointee)
type changes map[any]bool

type (
	element string
	pointee string
)

func elementOf(container ssa.Value) element {
	t := container.Type().Underlying()
	if ptr, ok := t.(*types.Pointer); ok { // to an array
		t = ptr.Elem().Underlying()
	}
	return element(types.TypeString(t, nil))
}

func pointeeOf(addr ssa.Value) pointee {
	if ptr, ok := addr.Type().Underlying().(*types.Pointer); ok {
		return pointee(types.TypeString(ptr.Elem(), nil))
	}
	return ""
}

// add records a change of the variable with the address addr.
func (c changes) add(addr ssa.Value) {
	switch x := addr.(type) {
	case *ssa.Global:
		c[x] = true
	case *ssa.IndexAddr:
		c[elementOf(x.X)] = true
	case *ssa.FieldAddr:
		if key, ok := engine.ResolveFieldKey(x); ok {
			c[key] = true
		} else {
			c[pointeeOf(x)] = true
		}
	default:
		c[pointeeOf(x)] = true
	}
}

// has reports whether the goroutines possibly change the variable with the address addr.
func (c changes) has(addr ssa.Value) bool {
	if c[pointeeOf(addr)] {
		return true
	}
	switch x := addr.(type) {
	case *ssa.Global:
		return c[x]
	case *ssa.IndexAddr:
		return c[elementOf(x.X)]
	case *ssa.FieldAddr:
		key, ok := engine.ResolveFieldKey(x)
		return !ok || c[key] || c[pointeeOf(x.X)] // a change of the struct changes all its fields
	}
	return false
}

// findChanges finds the changes of the package. It follows all the functions that the code of a goroutine names or can call.
func (r *Runs) findChanges() changes {
	out := make(changes)
	seen := make(map[*ssa.Function]bool)
	var work []*ssa.Function
	add := func(fn *ssa.Function) {
		if fn = r.wrapped(engine.Declared(fn)); fn != nil && fn.Pkg == r.prog.SSA.Pkg && !seen[fn] {
			seen[fn] = true
			work = append(work, fn)
		}
	}
	methods, values := r.dynamicTargets()
	// own tells whether each run has its own object v.
	examine := func(instr ssa.Instruction, own func(v ssa.Value) bool) {
		switch x := instr.(type) {
		case *ssa.Store:
			if !own(baseOf(x.Addr)) {
				out.add(x.Addr)
			}
		case *ssa.MapUpdate:
			if !own(x.Map) {
				out[elementOf(x.Map)] = true
			}
		case ssa.CallInstruction:
			common := x.Common()
			switch {
			case common.IsInvoke():
				for _, fn := range methods[common.Method.Name()] {
					add(fn)
				}
			case common.StaticCallee() == nil:
				for _, fn := range values[signatureKey(common.Signature())] {
					add(fn)
				}
			}
			if addr := changesAtomic(common); addr != nil && !own(baseOf(addr)) {
				out.add(addr)
			}
			if r.changesArguments(common) {
				for _, arg := range common.Args {
					switch arg.Type().Underlying().(type) {
					case *types.Map, *types.Slice:
						if !own(baseOf(arg)) {
							out[elementOf(arg)] = true
						}
					}
				}
			}
		}
		for _, operand := range instr.Operands(nil) {
			if fn, ok := (*operand).(*ssa.Function); ok {
				add(fn)
			}
		}
	}
	for _, fn := range r.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				start, ok := instr.(ssa.CallInstruction)
				if !ok || !startsGoroutine(start) {
					r.supplied(instr, func(fn *ssa.Function, _ facts.CallbackRun) { add(fn) })
					continue
				}
				loop := engine.LoopAround(start)
				own := func(v ssa.Value) bool { return isNew(v) && engine.MadeIn(loop, v) }
				examine(start, own)
				for b := range loop {
					for _, instr := range b.Instrs {
						examine(instr, own)
					}
				}
			}
		}
	}
	for i := 0; i < len(work); i++ {
		for _, b := range work[i].Blocks {
			for _, instr := range b.Instrs {
				examine(instr, isNew)
			}
		}
	}
	return out
}

// dynamicTargets returns the functions that a dynamic call can run: the methods by name, and the functions that the code uses as
// values by signature.
func (r *Runs) dynamicTargets() (methods, values map[string][]*ssa.Function) {
	methods, values = make(map[string][]*ssa.Function), make(map[string][]*ssa.Function)
	seen := make(map[*ssa.Function]bool)
	for _, fn := range r.prog.Funcs {
		if fn.Signature.Recv() != nil {
			methods[fn.Name()] = append(methods[fn.Name()], fn)
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, isCall := instr.(ssa.CallInstruction)
				for _, operand := range instr.Operands(nil) {
					value, ok := (*operand).(*ssa.Function)
					if !ok || seen[value] || isCall && operand == &call.Common().Value {
						continue
					}
					seen[value] = true
					key := signatureKey(value.Signature)
					values[key] = append(values[key], value)
				}
			}
		}
	}
	return methods, values
}

// signatureKey returns a text for the types of the parameters and the results of a function.
func signatureKey(sig *types.Signature) string {
	var key strings.Builder
	for _, tuple := range []*types.Tuple{sig.Params(), sig.Results()} {
		for v := range tuple.Variables() {
			key.WriteString(types.TypeString(v.Type(), nil) + ",")
		}
		key.WriteByte(';')
	}
	return key.String()
}

// wrapped returns the method that a wrapper such as the function of a method value calls, or fn itself.
func (r *Runs) wrapped(fn *ssa.Function) *ssa.Function {
	if fn != nil && fn.Pkg == nil {
		if method, ok := fn.Object().(*types.Func); ok {
			return r.prog.SSA.Pkg.Prog.FuncValue(method.Origin())
		}
	}
	return fn
}

// changesAtomic returns the address of the variable that a call of package sync/atomic changes, or nil.
func changesAtomic(common *ssa.CallCommon) ssa.Value {
	if addr := atomicAddr(common); addr != nil && !strings.HasPrefix(common.StaticCallee().Name(), "Load") {
		return addr
	}
	return nil
}

// atomicAddr returns the address of the variable that a call of package sync/atomic uses, or nil.
func atomicAddr(common *ssa.CallCommon) ssa.Value {
	callee := engine.Declared(common.StaticCallee())
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg.Path() != "sync/atomic" || len(common.Args) == 0 {
		return nil
	}
	return common.Args[0]
}

// gated reports whether instr runs only for a value that the goroutines change, such as a flag that tells that another
// goroutine is busy. The code possibly does not permit two runs at the same time.
func (r *Runs) gated(instr ssa.Instruction) bool {
	return r.gatedIn(instr, make(map[any]bool))
}

// dependsOnChange reports whether the value v possibly comes from a variable that the goroutines change. seen holds the values and
// the functions that the search already examines.
func (r *Runs) dependsOnChange(v ssa.Value, seen map[any]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	from := func(v ssa.Value) bool { return r.dependsOnChange(v, seen) }
	switch x := v.(type) {
	case *ssa.BinOp:
		return from(x.X) || from(x.Y)
	case *ssa.UnOp:
		return x.Op == token.MUL && r.changed.has(x.X) || from(x.X)
	case *ssa.Alloc:
		return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && store.Addr == x && (from(store.Val) || r.gatedIn(store, seen))
		})
	case *ssa.Phi:
		for i, edge := range x.Edges {
			instrs := x.Block().Preds[i].Instrs
			if from(edge) || r.gatedIn(instrs[len(instrs)-1], seen) {
				return true
			}
		}
		return false
	case *ssa.Extract:
		return from(x.Tuple)
	case *ssa.Lookup:
		return r.changed[elementOf(x.X)]
	case *ssa.Call:
		if addr := atomicAddr(&x.Call); addr != nil {
			return r.changed.has(addr)
		}
		fn := engine.Declared(x.Call.StaticCallee())
		if fn == nil || fn.Pkg != r.prog.SSA.Pkg {
			return r.tests(x)
		}
		if seen[fn] {
			return false
		}
		seen[fn] = true
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			ret, ok := instr.(*ssa.Return)
			return ok && (slices.ContainsFunc(ret.Results, from) || r.gatedIn(ret, seen))
		})
	}
	return false
}

// tests reports whether the call of unknown code possibly tells the state of an object that the goroutines share, as in
// s.limiter.TryAcquire(1).
func (r *Runs) tests(call *ssa.Call) bool {
	results := call.Call.Signature().Results()
	if _, isBuiltin := call.Call.Value.(*ssa.Builtin); isBuiltin {
		return false
	}
	if method := engine.CalleeOf(&call.Call); method != nil && method.Pkg() != nil && engine.IsStdlibPkg(method.Pkg().Path()) {
		return false
	}
	for result := range results.Variables() {
		if basic, ok := result.Type().Underlying().(*types.Basic); ok && basic.Info()&types.IsBoolean != 0 {
			return true
		}
	}
	return false
}

// gatedIn is gated for a search that already examines the values in seen.
func (r *Runs) gatedIn(instr ssa.Instruction, seen map[any]bool) bool {
	found := false
	engine.Conditions(instr, func(branch *ssa.If, _ bool) { found = found || r.dependsOnChange(branch.Cond, seen) })
	return found
}

// changesArguments reports whether a call can change the lists and maps that it gets, and its callee is not in the package.
func (r *Runs) changesArguments(common *ssa.CallCommon) bool {
	if builtin, ok := common.Value.(*ssa.Builtin); ok {
		return builtin.Name() == "copy"
	}
	callee := engine.Declared(common.StaticCallee())
	return callee == nil || callee.Pkg != r.prog.SSA.Pkg
}

// baseOf returns the object that contains the variable with the address addr.
func baseOf(addr ssa.Value) ssa.Value {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
		case *ssa.IndexAddr:
			addr = x.X
		case *ssa.Slice:
			addr = x.X
		default:
			return addr
		}
	}
}

// isNew reports whether the function makes the object v.
func isNew(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice:
		return true
	}
	return false
}
