package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the values that a field or a variable of a function can have at a load, also if a helper or a function literal changes it:
//
//	h := holder{fn: open}
//	useOther(&h) // assigns a different function to h.fn
//	err := h.fn()
//
// The search accepts only instructions that it knows. If the code uses the address in a different way, the values are not known.

const (
	maxFieldParts = 64 // the values that one search visits
	maxFieldCalls = 4  // the functions that it enters, one from the other
)

// part is a field of the struct value v, or v itself if path is empty. path has the indexes of the fields that lead to it.
type part struct {
	v    ssa.Value
	path []int
	in   *frame // the call of the function that has v, or nil for the function in which the search starts
	// through are the stores by which the value came here.
	through []selection
}

// selection is a store that gives a value to a load, in the function of the frame in. stores has all the stores to the part.
type selection struct {
	load   *ssa.UnOp
	store  storeTo
	stores []storeTo
	in     *frame
}

// frame is a call that the search entered.
type frame struct {
	call  *ssa.Call
	outer *frame
	depth int
}

// enter returns the frame for a call in the function of the frame in. It returns nil if there are too many of them.
func (in *frame) enter(call *ssa.Call) *frame {
	if in == nil {
		return &frame{call: call, depth: 1}
	}
	if in.depth >= maxFieldCalls {
		return nil
	}
	return &frame{call, in, in.depth + 1}
}

// inField returns the values that the program assigns to v, a field of an object or a variable of the function, or of an object of which this
// one is a copy. It returns nothing for a different value, and if code that it does not know possibly assigns one.
func (r *Results) inField(v ssa.Value) []ssa.Value {
	var values []ssa.Value
	for _, p := range r.partsIn(v) {
		values = append(values, p.v)
	}
	return values
}

// partsIn is inField with the way of each value. The caller must not change the result.
func (r *Results) partsIn(v ssa.Value) []part {
	if known, ok := r.parts.Load(v); ok {
		return known.([]part)
	}
	parts := findParts(v)
	if _, isLoad := v.(*ssa.UnOp); isLoad {
		r.parts.Store(v, parts) // the walks ask again in each of their states
	}
	return parts
}

func findParts(v ssa.Value) []part {
	switch v.(type) {
	case *ssa.Field, *ssa.UnOp:
		if values := partValues(part{v: v}, nil); len(values) != 1 || values[0].v != v {
			return values
		}
	}
	return nil // not a field
}

// partValues returns the values that the program assigns to the part p, or nothing if it does not show them. given returns the argument for a
// parameter of the function in which the search starts, or nil. It can be nil: such a parameter is then a value itself.
func partValues(p part, given func(*ssa.Parameter) ssa.Value) []part {
	var values []part
	parts := []part{p}
	var through []selection
	add := func(v ssa.Value, path []int, in *frame) {
		if !slices.ContainsFunc(parts, func(p part) bool { return p.v == v && p.in == in && slices.Equal(p.path, path) }) {
			parts = append(parts, part{v, path, in, through})
		}
	}
	for i := 0; i < len(parts); i++ { // the list becomes longer
		if i >= maxFieldParts {
			return nil
		}
		path, in := parts[i].path, parts[i].in
		through = parts[i].through
		switch x := parts[i].v.(type) {
		case *ssa.Field:
			add(x.X, append([]int{x.Field}, path...), in)
			continue
		case *ssa.Phi:
			for _, edge := range x.Edges {
				add(edge, path, in)
			}
			continue
		case *ssa.Const:
			if zero := zeroIn(x.Type(), path); len(path) > 0 && zero != nil { // config{}
				add(zero, nil, in)
				continue
			}
		case *ssa.Parameter:
			if in != nil {
				add(in.call.Call.Args[slices.Index(x.Parent().Params, x)], path, in.outer)
				continue
			}
			if given != nil {
				if arg := given(x); arg != nil {
					add(arg, path, nil)
					continue
				}
			}
		case *ssa.Call:
			callee, inner := x.Call.StaticCallee(), in.enter(x)
			if len(path) > 0 && callee != nil && len(callee.Blocks) > 0 && callee.Recover == nil && inner != nil {
				for _, ret := range returnsOf(callee) {
					add(ret.Results[0], path, inner)
				}
				continue
			}
		case *ssa.UnOp:
			if object, inObject := objectAt(x.X, path); object != nil && x.Op == token.MUL {
				stores, known := storesOf(object, inObject, 0)
				if !known {
					return nil
				}
				made := madeAt(object)
				excluded := excludedBefore(x, made)
				stores = append(stores, startsOf(object, inObject, stores, x, excluded, 0)...)
				for _, s := range lastBefore(stores, x) {
					if s.at != made && !canAvoid(made, s.at, func(ssa.Instruction) bool { return false }, excluded) {
						continue // the conditions around the load exclude the store
					}
					from := in
					for _, call := range s.calls {
						if from = from.enter(call); from == nil {
							return nil
						}
					}
					through = append(slices.Clip(parts[i].through), selection{x, s, stores, in})
					add(s.value, s.path, from)
				}
				continue
			}
		}
		if len(path) > 0 {
			return nil // the code does not show the object
		}
		values = append(values, parts[i])
	}
	return values
}

// objectAt returns the object that has the field at addr, and the path in it to the part of the field with the path. The object is a
// variable of the function, or the result of a call. It is nil for a different address.
func objectAt(addr ssa.Value, path []int) (ssa.Value, []int) {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr, path = x.X, append([]int{x.Field}, path...)
		case *ssa.Alloc, *ssa.Call, *ssa.Extract:
			return x, path
		default:
			return nil, nil
		}
	}
}

// madeAt returns the instruction that makes an object of objectAt.
func madeAt(object ssa.Value) ssa.Instruction {
	if call, _ := resultOf(object); call != nil {
		return call
	}
	return object.(ssa.Instruction)
}

// storesOf is storesTo for an object of objectAt. It also returns the stores of the constructor that made the object.
func storesOf(object ssa.Value, path []int, depth int) (stores []storeTo, known bool) {
	if stores, known = storesTo(object, path, depth); !known {
		return nil, false
	}
	call, index := (*ssa.Call)(nil), 0
	switch x := object.(type) {
	case *ssa.Alloc:
		return stores, true
	case *ssa.Call:
		call = x
	case *ssa.Extract:
		call, _ = x.Tuple.(*ssa.Call)
		index = x.Index
	}
	if call == nil {
		return nil, false
	}
	callee := call.Call.StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 || callee.Recover != nil || depth >= maxFieldCalls {
		return nil, false
	}
	for _, ret := range returnsOf(callee) {
		result := ret.Results[index]
		if engine.IsNilConst(result) {
			continue
		}
		made, inMade := objectAt(result, path)
		if made == nil {
			return nil, false
		}
		inner, ok := storesOf(made, inMade, depth+1)
		if !ok {
			return nil, false
		}
		for _, s := range lastBefore(inner, ret) {
			stores = append(stores, storeTo{s.value, s.path, call, false, append([]*ssa.Call{call}, s.calls...), s.store})
		}
	}
	return stores, true
}

// startsOf returns a store for the zero value of the part with the path of the object, if the part can still have it at the instruction end. stores
// has the known stores to the part, and excluded is the result of excludedBefore. A constructor can also give an object without a value in the part.
func startsOf(object ssa.Value, path []int, stores []storeTo, end ssa.Instruction, excluded func(*ssa.If, bool) bool, depth int) []storeTo {
	if slices.ContainsFunc(stores, func(s storeTo) bool { return s.always && engine.Dominates(s.at, end) }) {
		return nil
	}
	canKeep := func(made ssa.Instruction) bool {
		return !isComparedWithNil(object, path, end) && canAvoid(made, end, func(instr ssa.Instruction) bool {
			return slices.ContainsFunc(stores, func(s storeTo) bool { return s.always && s.at == instr })
		}, excluded)
	}
	call, index := resultOf(object)
	if call == nil {
		made, ok := object.(*ssa.Alloc)
		if !ok {
			return nil
		}
		zero := zeroAt(made.Type(), path)
		if zero == nil || !canKeep(made) {
			return nil
		}
		return []storeTo{{value: zero, at: made, store: made}}
	}
	if depth >= maxFieldCalls || !canKeep(call) {
		return nil
	}
	var starts []storeTo
	for _, ret := range returnsOf(call.Call.StaticCallee()) {
		made, inMade := objectAt(ret.Results[index], path)
		if made == nil {
			continue // the nil of a failure
		}
		inner, _ := storesOf(made, inMade, depth+1)
		for _, s := range startsOf(made, inMade, inner, ret, excludedBefore(ret, madeAt(made)), depth+1) {
			starts = append(starts, storeTo{value: s.value, at: call, calls: append([]*ssa.Call{call}, s.calls...), store: s.store})
		}
	}
	return starts
}

// returnsOf returns the return statements of fn.
func returnsOf(fn *ssa.Function) []*ssa.Return {
	var returns []*ssa.Return
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok && b != fn.Recover {
			returns = append(returns, ret)
		}
	}
	return returns
}

// storeTo is a store to a part of an object, or to a struct around it. path leads from the stored value to the part.
type storeTo struct {
	value ssa.Value
	path  []int
	// at is the place of the store in the function that has the address: the store, or the call of the function that contains it.
	at     ssa.Instruction
	always bool        // each run through at does the store
	calls  []*ssa.Call // the calls from that function to the function of the store
	store  ssa.Instruction
}

// lastBefore returns the stores whose value the part can have at the instruction end: they come before it, and none of the later ones always
// replaces their value.
func lastBefore(stores []storeTo, end ssa.Instruction) []storeTo {
	var last []storeTo
	for _, s := range stores {
		if comesBefore(s.at, end) && !slices.ContainsFunc(stores, func(later storeTo) bool {
			return later.always && later.at != s.at && !canAvoid(s.at, end, func(instr ssa.Instruction) bool { return instr == later.at }, nil)
		}) {
			last = append(last, s)
		}
	}
	return last
}

// canAvoid reports whether a run can get from the instruction start to the instruction end, and not through an instruction for which avoided is
// true. A condition with constants has one result, for example in the first iteration of a loop. excluded tells which other results the run does
// not have. It can be nil.
func canAvoid(start, end ssa.Instruction, avoided func(ssa.Instruction) bool, excluded func(branch *ssa.If, holds bool) bool) bool {
	type edge struct{ from, to *ssa.BasicBlock }
	seen := make(map[edge]bool)
	var enter func(e edge) bool
	// visit continues after the first instructions of the block, which the run entered by the edge.
	visit := func(e edge, instrs []ssa.Instruction) bool {
		for _, instr := range instrs {
			switch {
			case avoided(instr):
				return false
			case instr == end:
				return true
			}
		}
		next := e.to.Succs
		if branch, ok := e.to.Instrs[len(e.to.Instrs)-1].(*ssa.If); ok {
			if holds := constantAt(branch.Cond, e.from, e.to, make(map[*ssa.BinOp]constant.Value)); holds != nil && holds.Kind() == constant.Bool {
				if next = next[:1]; !constant.BoolVal(holds) {
					next = e.to.Succs[1:]
				}
			} else if excluded != nil && excluded(branch, true) {
				next = next[1:]
			} else if excluded != nil && excluded(branch, false) {
				next = next[:1]
			}
		}
		return slices.ContainsFunc(next, func(to *ssa.BasicBlock) bool { return enter(edge{e.to, to}) })
	}
	enter = func(e edge) bool {
		if seen[e] {
			return false
		}
		seen[e] = true
		return visit(e, e.to.Instrs)
	}
	b := start.Block()
	return visit(edge{nil, b}, b.Instrs[slices.Index(b.Instrs, start)+1:])
}

// constantAt returns the value that v has in the block b if a run enters it from the block from, or nil if it is not a constant. known
// has the results of the calculations that the search already examined.
func constantAt(v ssa.Value, from, b *ssa.BasicBlock, known map[*ssa.BinOp]constant.Value) constant.Value {
	switch x := v.(type) {
	case *ssa.Const:
		return x.Value
	case *ssa.Phi:
		if i := slices.Index(b.Preds, from); x.Block() == b && i >= 0 {
			if k, ok := x.Edges[i].(*ssa.Const); ok {
				return k.Value
			}
		}
	case *ssa.BinOp:
		result, ok := known[x]
		if !ok {
			result = calculate(x.Op, constantAt(x.X, from, b, known), constantAt(x.Y, from, b, known), x.Type())
			known[x] = result
		}
		return result
	}
	return nil
}

// calculate returns the result of an operation that compares, adds or subtracts two integers. It is nil if one of them is not known, if the type
// t of the result cannot hold it, or for a different operation.
func calculate(op token.Token, left, right constant.Value, t types.Type) constant.Value {
	if left == nil || right == nil || left.Kind() != constant.Int || right.Kind() != constant.Int {
		return nil
	}
	switch op {
	case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
		return constant.MakeBool(constant.Compare(left, op, right))
	case token.ADD, token.SUB:
		sum := constant.BinaryOp(left, op, right)
		if n, exact := constant.Int64Val(sum); !exact || len(numbersOf(t).and(numbers{{n, n}})) == 0 {
			return nil // the type cannot hold the number
		}
		return sum
	}
	return nil
}

// comesBefore reports whether a run can get from the instruction first to the instruction second of the same function.
func comesBefore(first, second ssa.Instruction) bool {
	if first.Block() == second.Block() && engine.Dominates(first, second) {
		return true
	}
	return slices.ContainsFunc(first.Block().Succs, func(next *ssa.BasicBlock) bool { return reachesWithout(next, second.Block(), nil) })
}

// storesTo returns the stores to the part with the path of the object at addr. known is false if the code uses the address in a different
// way: other code then possibly changes the part.
func storesTo(addr ssa.Value, path []int, depth int) (stores []storeTo, known bool) {
	if depth > maxFieldCalls {
		return nil, false
	}
	add := func(inner []storeTo, ok bool) bool {
		stores = append(stores, inner...)
		return ok
	}
	for _, ref := range *addr.Referrers() {
		if engine.OnlyLoads(ref) {
			continue
		}
		known := false
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr == addr {
				known = add([]storeTo{{value: x.Val, path: path, at: x, always: true, store: x}}, true)
			} else {
				known = add(storesByCopy(x, path, depth))
			}
		case *ssa.FieldAddr:
			if len(path) > 0 {
				known = x.Field != path[0] || add(storesTo(x, path[1:], depth))
			}
		case *ssa.Call:
			known = add(storesByCall(x, addr, path, depth))
		case *ssa.MakeClosure:
			known = add(storesByLiteral(x, addr, path, depth))
		case *ssa.Return:
			// The caller gets an object that this function made only after each instruction of the function.
			object, _ := objectAt(addr, nil)
			known = object != nil
		}
		if !known {
			return nil, false
		}
	}
	return stores, true
}

// storesByCopy is storesTo for the copies of the address: store puts it into a variable, or into a field.
//
//	n := node{p: &h}
//	n.p.fn = open
func storesByCopy(store *ssa.Store, path []int, depth int) (stores []storeTo, known bool) {
	copies, known := copiesIn(store.Addr, nil, depth+1)
	if !known {
		return nil, false
	}
	for _, pointer := range copies {
		inner, ok := storesTo(pointer, path, depth+1)
		if !ok {
			return nil, false
		}
		stores = append(stores, inner...)
	}
	return stores, true
}

// copiesIn returns the loads of the pointer that the function keeps in a variable: at addr, or in the field with the path. known is false
// if the variable can also have a different pointer, or if a different function gets it.
func copiesIn(addr ssa.Value, path []int, depth int) (copies []ssa.Value, known bool) {
	object, inObject := objectAt(addr, path)
	if object == nil {
		return nil, false
	}
	stores, known := storesOf(object, inObject, depth)
	if !known || len(stores) != 1 || len(stores[0].calls) > 0 {
		return nil, false
	}
	return loadsOf(object, inObject, depth)
}

// loadsOf returns the pointers that the function loads from the part with the path of the object at addr.
func loadsOf(addr ssa.Value, path []int, depth int) (pointers []ssa.Value, known bool) {
	for _, ref := range *addr.Referrers() {
		var inner []ssa.Value
		known := true
		switch x := ref.(type) {
		case *ssa.UnOp:
			inner, known = pointersOf(x, path, depth)
		case *ssa.FieldAddr:
			if len(path) > 0 && x.Field == path[0] {
				inner, known = loadsOf(x, path[1:], depth)
			}
		case *ssa.Store, *ssa.DebugRef:
		default:
			known = false
		}
		if !known {
			return nil, false
		}
		pointers = append(pointers, inner...)
	}
	return pointers, true
}

// pointersOf returns the copies of the pointer in the part with the path of the value v. An empty path is for v itself.
func pointersOf(v ssa.Value, path []int, depth int) (pointers []ssa.Value, known bool) {
	if len(path) == 0 {
		return []ssa.Value{v}, true
	}
	for _, ref := range *v.Referrers() {
		var inner []ssa.Value
		known := false
		switch x := ref.(type) {
		case *ssa.DebugRef:
			known = true
		case *ssa.Field:
			if known = x.Field != path[0]; !known {
				inner, known = pointersOf(x, path[1:], depth)
			}
		case *ssa.Store:
			inner, known = copiesIn(x.Addr, path, depth+1)
		}
		if !known {
			return nil, false
		}
		pointers = append(pointers, inner...)
	}
	return pointers, true
}

// storesByCall is storesTo for a function that gets the address as an argument.
func storesByCall(call *ssa.Call, addr ssa.Value, path []int, depth int) (stores []storeTo, known bool) {
	callee := call.Call.StaticCallee()
	if callee == nil || len(callee.Blocks) == 0 {
		return nil, false
	}
	for i, arg := range call.Call.Args {
		if arg != addr {
			continue
		}
		inner, ok := storesTo(callee.Params[i], path, depth+1)
		if !ok {
			return nil, false
		}
		stores = append(stores, seenFrom(call, callee, inner)...)
	}
	return stores, true
}

// storesByLiteral is storesTo for a function literal that uses the variable at addr.
func storesByLiteral(closure *ssa.MakeClosure, addr ssa.Value, path []int, depth int) (stores []storeTo, known bool) {
	fn := closure.Fn.(*ssa.Function)
	var inner []storeTo
	for i, binding := range closure.Bindings {
		if binding != addr {
			continue
		}
		found, ok := storesTo(fn.FreeVars[i], path, depth+1)
		if !ok {
			return nil, false
		}
		inner = append(inner, found...)
	}
	if len(inner) == 0 {
		return nil, true
	}
	for _, ref := range *closure.Referrers() {
		if _, ok := ref.(*ssa.DebugRef); ok {
			continue
		}
		call, ok := ref.(*ssa.Call)
		if !ok || call.Call.Value != closure || slices.Contains(call.Call.Args, ssa.Value(closure)) {
			return nil, false // nobody knows when the literal runs, and with which arguments
		}
		stores = append(stores, seenFrom(call, fn, inner)...)
	}
	return stores, true
}

// seenFrom returns the stores of fn as the function with the call sees them.
func seenFrom(call *ssa.Call, fn *ssa.Function, stores []storeTo) []storeTo {
	returns := returnsOf(fn)
	atEnd := func(s storeTo) bool {
		return s.always && fn.Recover == nil && every(returns, func(ret *ssa.Return) bool { return engine.Dominates(s.at, ret) })
	}
	var seen []storeTo
	for _, s := range stores {
		if slices.ContainsFunc(stores, func(later storeTo) bool { return later.at != s.at && atEnd(later) && engine.Dominates(s.at, later.at) }) {
			continue // the function replaces this value
		}
		seen = append(seen, storeTo{s.value, s.path, call, atEnd(s), append([]*ssa.Call{call}, s.calls...), s.store})
	}
	return seen
}
