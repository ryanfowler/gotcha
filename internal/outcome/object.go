package outcome

import (
	"go/token"
	"go/types"
	"slices"
	"strconv"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file knows which object an instruction uses, if the main function leads to it through known calls:
//
//	a, b := newStore(), newStore()
//	a.close() // sets closed of the first object
//	b.use()   // loads closed of the second one

// object is the part with the path of a package variable, or of an object that the code makes.
type object struct {
	variable *ssa.Global
	made     []ssa.Instruction // the calls from the main function to the instruction that makes the object, and this instruction
	path     string
}

// is reports whether two objects are the same one, if made does not run again.
func (o object) is(other object) bool {
	return o.variable == other.variable && o.path == other.path && slices.Equal(o.made, other.made)
}

// isMoved reports whether code copies complete structs of the type that has the field at place. A value then gets to a different object without
// a store in the field.
func (r *Results) isMoved(place any) bool {
	owner := r.uses().ownerOf(place)
	var isPart func(name *types.TypeName) bool
	isPart = func(name *types.TypeName) bool { return name == owner || partsOf(name.Type(), isPart) }
	return owner == nil || r.prog.IsCopied(owner.Type()) || slices.ContainsFunc(r.prog.Funcs, func(fn *ssa.Function) bool {
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			load, ok := instr.(*ssa.UnOp)
			return ok && load.Op == token.MUL && partsOf(types.NewArray(load.Type(), 1), isPart)
		})
	})
}

// objectAt returns the memory that the last instruction of the way loads or changes. ok is false if the code does not show it.
func (r *Results) objectAt(way []ssa.Instruction) (of object, ok bool) {
	calls := way[:len(way)-1]
	switch x := way[len(way)-1].(type) {
	case *ssa.Store:
		return r.objectOf(x.Addr, "", calls, 0)
	case *ssa.UnOp:
		return r.objectOf(x.X, "", calls, 0)
	case *ssa.Call: // of sync/atomic
		if len(x.Call.Args) > 0 {
			return r.objectOf(x.Call.Args[0], "", calls, 0)
		}
	}
	return object{}, false
}

// objectOf returns the object to which the address v points. calls has the calls from the main function to the function of v.
func (r *Results) objectOf(v ssa.Value, path string, calls []ssa.Instruction, depth int) (of object, ok bool) {
	if depth > maxTraced {
		return object{}, false
	}
	next := func(v ssa.Value, calls []ssa.Instruction) (object, bool) { return r.objectOf(v, path, calls, depth+1) }
	switch x := v.(type) {
	case *ssa.Global:
		return object{variable: x, path: path}, true
	case *ssa.Alloc:
		return object{made: append(slices.Clone(calls), x), path: path}, true
	case *ssa.FieldAddr:
		path = "." + strconv.Itoa(x.Field) + path
		return next(x.X, calls)
	case *ssa.Parameter:
		if len(calls) > 0 {
			if arg := argumentOf(calls[len(calls)-1].(ssa.CallInstruction), x); arg != nil {
				return next(arg, calls[:len(calls)-1])
			}
		}
	case *ssa.FreeVar:
		if bound, up, ok := boundAt(x, calls); ok {
			return next(bound, up)
		}
	case *ssa.UnOp:
		if value, from, ok := r.keptBy(x, calls); ok {
			return next(value, from)
		}
	case *ssa.Call, *ssa.Extract:
		return r.objectFrom(x, path, calls, depth)
	}
	return object{}, false
}

// boundAt returns the value that x has in the function around its function literal, which calls the literal directly.
func boundAt(x *ssa.FreeVar, calls []ssa.Instruction) (bound ssa.Value, up []ssa.Instruction, ok bool) {
	bound, ok = engine.CapturedValue(x)
	if !ok || len(calls) == 0 || calls[len(calls)-1].Parent() != x.Parent().Parent() {
		return nil, nil, false
	}
	return bound, calls[:len(calls)-1], true
}

// keptBy returns the pointer that load gets from its variable, and the calls to the code of the pointer. The variable gets no other one.
func (r *Results) keptBy(load *ssa.UnOp, calls []ssa.Instruction) (value ssa.Value, from []ssa.Instruction, ok bool) {
	variable := load.X
	for free, isFree := variable.(*ssa.FreeVar); isFree; free, isFree = variable.(*ssa.FreeVar) {
		if variable, calls, ok = boundAt(free, calls); !ok {
			return nil, nil, false
		}
	}
	switch x := variable.(type) {
	case *ssa.Global:
		if _, known := r.prog.ValuesOf(load); !known || len(r.uses().stores[x]) != 1 {
			return nil, nil, false
		}
		store := r.uses().stores[x][0]
		fn := store.Parent()
		if isInLoop(store.Block()) || !isMain(fn) && fn != x.Pkg.Func("init") {
			return nil, nil, false
		}
		return store.Val, nil, true
	case *ssa.Alloc:
		value, ok = engine.SoleValue(x)
		made, isMade := value.(ssa.Instruction)
		isNew := func(at ssa.Instruction) bool { return at == ssa.Instruction(x) }
		return value, calls, ok && !(isMade && (made.Parent() != x.Parent() || engine.Reaches(made, made, isNew, nil)))
	}
	return nil, nil, false
}

// objectFrom returns the object that the result v of a call points to, if each return of the function gives this object or nil.
func (r *Results) objectFrom(v ssa.Value, path string, calls []ssa.Instruction, depth int) (of object, ok bool) {
	call, index := resultOf(v)
	if call == nil || len(calls) > maxStack {
		return object{}, false
	}
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Package() != r.prog.SSA.Pkg {
		return object{}, false
	}
	calls = append(slices.Clone(calls), call)
	isFound := false
	for _, b := range callee.Blocks {
		ret, isReturn := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !isReturn || engine.IsNilConst(ret.Results[index]) {
			continue
		}
		result, known := r.objectOf(ret.Results[index], path, calls, depth+1)
		if !known || isFound && !result.is(of) {
			return object{}, false
		}
		of, isFound = result, true
	}
	return of, isFound
}
