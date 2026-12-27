package reach

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
)

// firsts knows which code only the first run gets to. Two runs that both get there with one object are thus never at the same
// time, because one of them does not exist:
//
//	s.once.Do(func() { s.start() })
//
//	s.mu.Lock()
//	if s.done != nil {
//		s.mu.Unlock()
//		return
//	}
//	s.done = make(chan struct{})
//	s.mu.Unlock()
//	s.start()
type firsts struct {
	flags flags
	// reset holds the types of the variables of package sync and of the structs that the code replaces as a whole.
	reset map[string]bool
}

func firstsOf(res *lockset.Result, flags flags) firsts {
	f := firsts{flags, make(map[string]bool)}
	for _, fi := range res.Funcs {
		for _, b := range fi.Fn.Blocks {
			for _, instr := range b.Instrs {
				store, ok := instr.(*ssa.Store)
				if !ok {
					continue
				}
				if _, isNew := store.Addr.(*ssa.Alloc); !isNew {
					f.reset[types.TypeString(store.Val.Type(), nil)] = true
				}
			}
		}
	}
	return f
}

// call names the variable that lets only the first run come to the instruction at of fi, or returns nil. The variable is a field that
// the function finds without a value and then sets, in one critical section, and that no code clears.
func (f firsts) call(fi *lockset.FuncInfo, at ssa.Instruction) *claim.Object {
	unset := unsetVariables(at)
	if len(unset) == 0 {
		return nil
	}
	for _, test := range fi.Touches {
		load, ok := test.At().(*ssa.UnOp)
		if !ok || !slices.Contains(unset, load.X) || !f.staysSet(test.Var) {
			continue
		}
		field, ok := load.X.(*ssa.FieldAddr)
		if !ok || f.reset[types.TypeString(engine.Deref(field.X.Type()), nil)] {
			continue
		}
		for _, set := range f.flags[test.Var] {
			if set.Fn == fi.Fn && engine.Dominates(set.At(), at) && inOneSection(fi, test, set) {
				return variable(field, fi.Fn)
			}
		}
	}
	return nil
}

// staysSet reports whether no code of the package removes the value of a field that has one.
func (f firsts) staysSet(field *types.Var) bool {
	for _, set := range f.flags[field] {
		if store, ok := set.At().(*ssa.Store); !set.Private && (!ok || !engine.IsTrue(store.Val) && !engine.NeverNil(store.Val, store)) {
			return false
		}
	}
	return len(f.flags[field]) > 0
}

// once names the sync.Once whose method Do the instruction at calls, or returns nil.
func (f firsts) once(at ssa.CallInstruction) *claim.Object {
	if !engine.SSAFuncIs(at.Common().StaticCallee(), "(*sync.Once).Do") {
		return nil
	}
	once := at.Common().Args[0]
	field, ok := once.(*ssa.FieldAddr)
	if f.reset[types.TypeString(engine.Deref(once.Type()), nil)] || ok && f.reset[types.TypeString(engine.Deref(field.X.Type()), nil)] {
		return nil
	}
	return variable(once, at.Parent())
}

// variable names the variable at addr, or returns nil. An element has no name of its own.
func variable(addr ssa.Value, fn *ssa.Function) *claim.Object {
	object, ok := claim.ObjectOf(addr, fn)
	if !ok || claim.HasElement(object.Path) {
		return nil
	}
	return &object
}
