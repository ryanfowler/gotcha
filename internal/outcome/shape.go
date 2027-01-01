package outcome

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// shape tells which values the branches of a function need, and where. A way must know about a value only while a later branch
// needs it. Otherwise, ways that differ only in such a value are the same.
type shape struct {
	fn     *ssa.Function
	values []ssa.Value       // the values and the variables that a branch needs
	index  map[ssa.Value]int // in values
	blocks []blockShape      // by the index of the block
	// branches is false for a function without a branch that a way can know about.
	branches bool
	// setsStatus is true if the function can change the status of an HTTP response.
	setsStatus bool
	// request is the parameter with the request of a server, or nil; see requestOf.
	request *ssa.Parameter
}

type blockShape struct {
	defines []int      // the values that the block gives, also its phis
	phis    []*ssa.Phi // those in values
	events  []event    // in the order of the run
	live    bitset     // the values that a branch needs at the start of the block, after the phis
	keys    []int      // the values that the branch at the end of the block examines
}

// event is an instruction that changes what a way knows about a variable, or that reads the variable.
type event struct {
	variable int
	load     int       // the value that the instruction reads, or -1
	stored   ssa.Value // the new value, or nil if it is not known
	zero     bool      // the instruction makes the variable
}

type bitset []uint64

func (s bitset) has(i int) bool { return s[i/64]&(1<<(i%64)) != 0 }
func (s bitset) set(i int)      { s[i/64] |= 1 << (i % 64) }
func (s bitset) clear(i int)    { s[i/64] &^= 1 << (i % 64) }

// maxShape limits the memory for the live values of a function, in bits. The functions with more of them come from a generator.
const maxShape = 1 << 27

// shapeOf examines fn.
func shapeOf(fn *ssa.Function) *shape {
	s := &shape{fn: fn, index: make(map[ssa.Value]int), blocks: make([]blockShape, len(fn.Blocks))}
	add := func(v ssa.Value) {
		if _, ok := s.index[v]; !ok {
			s.index[v] = len(s.values)
			s.values = append(s.values, v)
		}
	}
	for _, b := range fn.Blocks {
		if branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok {
			for _, leaf := range leavesOf(branch.Cond) {
				add(leaf)
			}
			s.branches = true
		}
	}
	for i := 0; i < len(s.values); i++ {
		switch x := s.values[i].(type) {
		case *ssa.Phi:
			for _, edge := range x.Edges {
				for _, leaf := range leavesOf(edge) {
					add(leaf)
				}
			}
		case *ssa.UnOp:
			if variable, ok := variableOf(x); ok {
				add(variable)
			}
		case *ssa.Alloc:
			for _, ref := range *x.Referrers() {
				if store, ok := ref.(*ssa.Store); ok && store.Addr == x && tracked(x) {
					for _, leaf := range leavesOf(store.Val) {
						add(leaf)
					}
				}
			}
		}
	}
	s.setsStatus = setsStatus(fn, 0)
	if s.request = requestOf(fn); s.request != nil {
		add(s.request) // a condition can read a part of it from a different variable, see decodedField
	}
	if len(s.values)*len(fn.Blocks) > maxShape {
		s.branches = false
		return s
	}
	var variables []changing
	for i, v := range s.values {
		if variable, ok := v.(*ssa.Alloc); ok && tracked(variable) {
			variables = append(variables, changing{i, engine.ChangesOf(variable)})
		}
	}
	for _, b := range fn.Blocks {
		s.examine(b, variables)
	}
	s.findLive(fn)
	return s
}

// maxStatusCalls is the number of calls that setsStatus follows.
const maxStatusCalls = 3

// setsStatus reports whether fn, or a function that gets a response from it, possibly stores to the status of an HTTP response: it uses the
// address of the status for more than a load, or replaces the complete response. Code of a different
// package, and of a function value or an interface, is taken not to do this. At the limit, the code possibly does.
func setsStatus(fn *ssa.Function, depth int) bool {
	if depth > maxStatusCalls {
		return len(fn.Blocks) > 0
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.FieldAddr:
			if !isResponse(x.X) || engine.OnlyLoads(x) {
				return false
			}
			variable, ok := engine.FieldVar(x)
			return !ok || variable.Name() == "StatusCode"
		case *ssa.Store:
			_, isNew := x.Addr.(*ssa.Alloc)
			return !isNew && isResponse(x.Addr)
		case ssa.CallInstruction:
			callee := x.Common().StaticCallee()
			return callee != nil && callee != fn && slices.ContainsFunc(x.Common().Args, isResponse) && setsStatus(callee, depth+1)
		}
		return false
	}) || slices.ContainsFunc(fn.AnonFuncs, func(literal *ssa.Function) bool { return setsStatus(literal, depth+1) })
}

// variableOf returns the variable that load reads, if a way can know its value.
func variableOf(load *ssa.UnOp) (*ssa.Alloc, bool) {
	variable, ok := load.X.(*ssa.Alloc)
	return variable, ok && load.Op == token.MUL && tracked(variable)
}

// tracked reports whether a way can know the value of variable: it holds one value, and not a struct or an array.
func tracked(variable *ssa.Alloc) bool {
	switch variable.Type().Underlying().(*types.Pointer).Elem().Underlying().(type) {
	case *types.Basic, *types.Pointer, *types.Interface, *types.Slice, *types.Chan:
		return true
	}
	return false
}

// changing is a variable whose value a way can know.
type changing struct {
	index   int
	changes func(ssa.Instruction) bool // tells whether an instruction can give the variable a new value
}

// examine adds the events of b. The order of variables is fixed, because the order of the events decides the numbers of the terms.
func (s *shape) examine(b *ssa.BasicBlock, variables []changing) {
	out := &s.blocks[b.Index]
	for _, instr := range b.Instrs {
		v, isValue := instr.(ssa.Value)
		i, needed := s.index[v]
		needed = needed && isValue
		if needed {
			out.defines = append(out.defines, i)
		}
		switch x := instr.(type) {
		case *ssa.Phi:
			if needed {
				out.phis = append(out.phis, x)
			}
			continue
		case *ssa.Alloc:
			if needed && tracked(x) {
				out.events = append(out.events, event{variable: i, load: -1, zero: true})
			}
			continue
		case *ssa.UnOp:
			if variable, ok := variableOf(x); ok {
				if needed {
					out.events = append(out.events, event{variable: s.index[variable], load: i})
				}
				continue
			}
		case *ssa.If:
			for _, leaf := range leavesOf(x.Cond) {
				out.keys = append(out.keys, s.index[leaf])
			}
			if s.request != nil {
				out.keys = append(out.keys, s.index[s.request])
			}
			continue
		case *ssa.Store, *ssa.Call, *ssa.Select, *ssa.Send, *ssa.RunDefers:
		default:
			continue
		}
		for _, variable := range variables {
			if variable.changes(instr) {
				var stored ssa.Value
				// A store through a different pointer possibly changes another variable.
				if store, ok := instr.(*ssa.Store); ok && store.Addr == s.values[variable.index] {
					stored = store.Val
				}
				out.events = append(out.events, event{variable: variable.index, load: -1, stored: stored})
			}
		}
	}
}

// findLive finds the least sets of live values.
func (s *shape) findLive(fn *ssa.Function) {
	size := (len(s.values) + 63) / 64
	for i := range s.blocks {
		s.blocks[i].live = make(bitset, size)
	}
	add := func(live bitset, v ssa.Value) {
		for _, leaf := range leavesOf(v) {
			if i, ok := s.index[leaf]; ok {
				live.set(i)
			}
		}
	}
	queued := make([]bool, len(fn.Blocks))
	var work []*ssa.BasicBlock
	for _, b := range fn.Blocks {
		work, queued[b.Index] = append(work, b), true
	}
	live := make(bitset, size)
	for len(work) > 0 {
		b := work[len(work)-1]
		work, queued[b.Index] = work[:len(work)-1], false
		clear(live)
		for _, succ := range b.Succs {
			after := &s.blocks[succ.Index]
			edge := make(bitset, size)
			copy(edge, after.live)
			for _, phi := range after.phis {
				edge.clear(s.index[phi])
			}
			for _, phi := range after.phis {
				if !after.live.has(s.index[phi]) {
					continue
				}
				for i, pred := range succ.Preds {
					if pred == b {
						add(edge, phi.Edges[i])
					}
				}
			}
			for i := range live {
				live[i] |= edge[i]
			}
		}
		at := &s.blocks[b.Index]
		for _, i := range at.keys {
			live.set(i)
		}
		variables := make(map[int]bool)
		for i := len(at.events) - 1; i >= 0; i-- {
			e := at.events[i]
			switch {
			case e.load >= 0:
				if live.has(e.load) {
					live.set(e.variable)
				}
			case live.has(e.variable):
				live.clear(e.variable)
				if e.stored != nil {
					add(live, e.stored)
				}
			}
			variables[e.variable] = true
		}
		for _, i := range at.defines {
			if _, isPhi := s.values[i].(*ssa.Phi); !isPhi && !variables[i] {
				live.clear(i)
			}
		}
		changed := false
		for i := range live {
			changed = changed || at.live[i]|live[i] != at.live[i]
			at.live[i] |= live[i]
		}
		if changed {
			for _, pred := range b.Preds {
				if !queued[pred.Index] {
					work, queued[pred.Index] = append(work, pred), true
				}
			}
		}
	}
}

// leavesOf returns the values from which the code calculates v in one step of the way: the phis, the loads, the results of calls, the values
// that these calls get, and the errors of completeReads. A variable whose address a call gets stands for its value. v itself is one of them,
// if a way can know something about it.
func leavesOf(v ssa.Value) []ssa.Value {
	var leaves []ssa.Value
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if v == nil || seen[v] {
			return
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.Const, *ssa.Function, *ssa.Global, *ssa.Builtin:
			return
		case *ssa.ChangeType:
			visit(x.X)
			return
		case *ssa.ChangeInterface:
			visit(x.X)
			return
		}
		leaves = append(leaves, v)
		switch x := v.(type) {
		case *ssa.BinOp:
			visit(x.X)
			visit(x.Y)
		case *ssa.UnOp:
			if x.Op != token.MUL {
				visit(x.X)
			} else if _, ok := variableOf(x); !ok {
				visit(x.X)
			}
		case *ssa.FieldAddr:
			visit(x.X)
		case *ssa.Alloc:
			visit(storedStruct(x))
		case *ssa.Convert:
			visit(x.X)
		case *ssa.MakeInterface:
			visit(x.X)
		case *ssa.MakeSlice:
			visit(x.Len)
		case *ssa.TypeAssert:
			visit(x.X)
		case *ssa.Call:
			visit(x.Call.Value)
			for _, arg := range x.Call.Args {
				visit(arg)
			}
			for _, err := range completeReads(x) {
				visit(err)
			}
		case *ssa.MakeClosure:
			for _, bound := range x.Bindings {
				visit(bound)
			}
		case *ssa.Extract:
			switch tuple := x.Tuple.(type) {
			case *ssa.Call:
				if isBool(x.Type()) {
					for _, arg := range tuple.Call.Args {
						visit(arg)
					}
				}
			case *ssa.TypeAssert:
				visit(tuple.X)
			case *ssa.Next:
				if source, ok := tuple.Iter.(*ssa.Range); ok {
					visit(source.X)
				}
			}
		}
	}
	visit(v)
	return leaves
}

func isBool(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsBoolean != 0
}
