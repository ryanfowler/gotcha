package callbacks

import (
	"go/types"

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

// changes finds the changes of the package. It follows all the functions that the code of a goroutine names, because the
// code can call them.
func (s *sites) changes() changes {
	out := make(changes)
	seen := make(map[*ssa.Function]bool)
	var work []*ssa.Function
	add := func(fn *ssa.Function) {
		if fn = engine.Declared(fn); fn != nil && fn.Pkg == s.prog.SSA.Pkg && !seen[fn] {
			seen[fn] = true
			work = append(work, fn)
		}
	}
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
			if x.Common().IsInvoke() {
				for _, fn := range s.implementations(x.Common()) {
					add(fn)
				}
			} else if s.changesArguments(x.Common()) {
				for _, arg := range x.Common().Args {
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
	for _, fn := range s.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				start, ok := instr.(ssa.CallInstruction)
				if !ok || !startsGoroutine(start) {
					s.supplied(instr, func(fn *ssa.Function, _ facts.CallbackRun) { add(fn) })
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

// changesArguments reports whether a call can change the lists and maps that it gets, and its callee is not in the package.
func (s *sites) changesArguments(common *ssa.CallCommon) bool {
	if builtin, ok := common.Value.(*ssa.Builtin); ok {
		return builtin.Name() == "copy"
	}
	callee := engine.Declared(common.StaticCallee())
	return callee == nil || callee.Pkg != s.prog.SSA.Pkg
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
