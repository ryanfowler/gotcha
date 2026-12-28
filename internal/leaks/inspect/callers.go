package inspect

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Callers has the instructions of the package that have each function as an operand. It follows
// objects and goroutines from a function to its only caller.
type Callers map[*ssa.Function][]ssa.Instruction

func (c *Checker) FindCallers() Callers {
	if c.callers != nil {
		return c.callers
	}
	u := make(Callers)
	c.callers = u
	var ops []*ssa.Value
	for _, fn := range c.FuncsAndInit() {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				ops = instr.Operands(ops[:0])
				for _, op := range ops {
					if used, ok := (*op).(*ssa.Function); ok {
						u[used] = append(u[used], instr)
					}
				}
			}
		}
	}
	return u
}

// Object returns a value that identifies the object to which v points: the field or the package
// variable that keeps it, or else the instruction that makes it. It follows the object into and
// out of the functions of the package. The result is nil if the object is not known.
func (u Callers) Object(v ssa.Value) any {
	for range engine.MaxSteps {
		v = engine.Origin(v)
		if load, ok := v.(*ssa.UnOp); ok {
			v = load.X
		}
		switch x := v.(type) {
		case *ssa.FieldAddr:
			if field, ok := engine.FieldVar(x); ok {
				return field
			}
			return nil
		case *ssa.Global:
			return x
		case *ssa.Alloc:
			if addr := keptIn(x); addr != nil {
				field, _ := engine.FieldVar(addr)
				return field
			}
			return x
		case *ssa.Parameter:
			if v = u.argument(x); v == nil {
				return nil
			}
		case *ssa.Extract:
			if v = onlyResult(x.Tuple, x.Index); v == nil {
				return nil
			}
		case *ssa.Call:
			if addr := keptIn(x); addr != nil {
				field, _ := engine.FieldVar(addr)
				return field
			}
			result := onlyResult(x, 0)
			if result == nil {
				return x
			}
			v = result
		default:
			return nil
		}
	}
	return nil
}

// keptIn returns the address of the field that keeps a pointer to the new object, or nil.
func keptIn(object ssa.Value) *ssa.FieldAddr {
	for _, ref := range *object.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Val == object {
			if addr, ok := store.Addr.(*ssa.FieldAddr); ok {
				if _, ok := engine.FieldVar(addr); ok {
					return addr
				}
			}
		}
	}
	return nil
}

// onlyResult returns the value that a function of this package returns as its result with the
// index i, if each return statement returns this value or nil. Else it returns nil.
func onlyResult(v ssa.Value, i int) ssa.Value {
	call, ok := v.(*ssa.Call)
	if !ok || call.Call.StaticCallee() == nil {
		return nil
	}
	var only ssa.Value
	for _, b := range call.Call.StaticCallee().Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		result := engine.Origin(engine.ReturnedValue(ret, i))
		if engine.IsNilConst(result) {
			continue
		}
		if only != nil && result != only {
			return nil
		}
		only = result
	}
	return only
}

// Goroutine returns the outermost function that is known to run in the same goroutine as fn.
func (u Callers) Goroutine(fn *ssa.Function) *ssa.Function {
	for range engine.MaxSteps {
		call := u.SoleUse(fn)
		if call == nil {
			break
		}
		if _, ok := call.(*ssa.Go); ok {
			break
		}
		fn = call.Parent()
	}
	return fn
}

// Outward returns call, and then the only call of each function around it in the same goroutine.
func (u Callers) Outward(call ssa.CallInstruction) []ssa.CallInstruction {
	calls := []ssa.CallInstruction{call}
	for range engine.MaxSteps {
		if call = u.SoleUse(call.Parent()); call == nil || IsGo(call) {
			break
		}
		calls = append(calls, call)
	}
	return calls
}

// FromOutside reports whether other packages can run the first of calls, a result of Outward, for an object that they have. v is a field of
// this object, or a package variable. last is the index of the call that is in the function with an exported name.
func (u Callers) FromOutside(calls []ssa.CallInstruction, v ssa.Value) (last int, ok bool) {
	last = slices.IndexFunc(calls, func(call ssa.CallInstruction) bool {
		fn := call.Parent()
		return fn.Object() != nil && fn.Object().Exported() && fn.Pkg != nil && fn.Pkg.Pkg.Name() != "main"
	})
	if last < 0 {
		return 0, false
	}
	entry := calls[last].Parent()
	switch owner := u.ownerOf(v, entry).(type) {
	case *ssa.Global:
		return last, true
	case *ssa.Parameter:
		return last, owner.Parent() == entry
	case *ssa.Alloc:
		return last, slices.ContainsFunc(*owner.Referrers(), func(ref ssa.Instruction) bool {
			ret, ok := ref.(*ssa.Return) // a new object for the caller
			return ok && ret.Parent() == entry
		})
	}
	return 0, false
}

// SameOwner reports whether v and other, which are loads of one field, surely have the field of one object.
func (u Callers) SameOwner(v, other ssa.Value) bool {
	a, b := u.ownerOf(v, nil), u.ownerOf(other, nil)
	if a == nil || b == nil {
		return false
	}
	object := u.Object(a)
	_, isField := object.(*types.Var)
	return object != nil && !isField && object == u.Object(b)
}

// ownerOf returns the object that has v in a field, or the package variable v. It follows the object to the function entry, or to the
// outermost one if entry is nil. The result is nil if the code does not show the object.
func (u Callers) ownerOf(v ssa.Value, entry *ssa.Function) ssa.Value {
	isField := false
	for range engine.MaxSteps {
		v = engine.Origin(v)
		if load, ok := v.(*ssa.UnOp); ok {
			v = load.X
		}
		switch x := v.(type) {
		case *ssa.Global:
			return x
		case *ssa.FieldAddr:
			if isField {
				return nil // a part of an object that a field keeps
			}
			isField, v = true, x.X
			continue
		case *ssa.Parameter:
			if arg := u.argument(x); arg != nil && x.Parent() != entry {
				v = arg
				continue
			}
		case *ssa.Call, *ssa.Alloc:
			if addr := keptIn(v); addr != nil && !isField {
				isField, v = true, addr.X
				continue
			}
		}
		if !isField {
			return nil
		}
		return v
	}
	return nil
}

// SoleUse returns the call of fn, if this is the only use of fn in the package.
func (u Callers) SoleUse(fn *ssa.Function) ssa.CallInstruction {
	if fn.Parent() != nil {
		return SoleCall(fn)
	}
	if len(u[fn]) != 1 {
		return nil
	}
	call, ok := u[fn][0].(ssa.CallInstruction)
	if !ok || call.Common().Value != fn {
		return nil
	}
	return call
}

// argument returns the value that the only call of the function of p gives to p, or nil.
func (u Callers) argument(p *ssa.Parameter) ssa.Value {
	call := u.SoleUse(p.Parent())
	i := slices.Index(p.Parent().Params, p)
	if call == nil || i < 0 || i >= len(call.Common().Args) {
		return nil
	}
	return call.Common().Args[i]
}
