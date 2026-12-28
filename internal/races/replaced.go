package races

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file examines two accesses through a field that gets a new pointer while its object is private. The search for races takes these
// stores as construction, but the field can have different pointers at the two accesses:
//
//	for range 3 {
//		batch := s.batch
//		s.batch = make([]int, 4)
//		go func() { batch[0]++ }()
//	}

// samePointer is the doubt about two accesses that can use different pointers of one field.
var samePointer = &doubt{}

// fieldLoad is a load of a pointer from a field, on the way to an access.
type fieldLoad struct {
	load *ssa.UnOp
	key  engine.FieldKey
	// at is the load, or the step of the examined function that leads to it.
	at ssa.Instruction
}

// fieldLoads returns the loads of replaced fields that give the memory of an access. way has the steps to the access, outermost first, and
// starts in the examined function.
func (c *checker) fieldLoads(way []ssa.Instruction) (loads []fieldLoad) {
	if len(way) == 0 {
		return nil
	}
	var values []ssa.Value
	switch x := way[len(way)-1].(type) {
	case *ssa.Store:
		values = []ssa.Value{x.Addr}
	case *ssa.MapUpdate:
		values = []ssa.Value{x.Map}
	case ssa.CallInstruction:
		values = x.Common().Args
	default:
		for _, operand := range x.Operands(nil) {
			values = append(values, *operand)
		}
	}
	for _, v := range values {
		for range engine.MaxSteps {
			next := v
			switch x := engine.Origin(v).(type) {
			case *ssa.FieldAddr:
				next = x.X
			case *ssa.IndexAddr:
				next = x.X
			case *ssa.Slice:
				next = x.X
			case *ssa.UnOp:
				if field, ok := x.X.(*ssa.FieldAddr); ok && isLoad(x) {
					if key, ok := engine.ResolveFieldKey(field); ok && len(c.replaced[key]) > 0 {
						found := fieldLoad{x, key, x}
						if x.Parent() != way[0].Parent() {
							found.at = way[0]
						}
						loads = append(loads, found)
					}
				}
				next = x.X
			case *ssa.Parameter:
				next = argumentOf(x, way)
			}
			if next == nil || next == v {
				break
			}
			v = next
		}
	}
	return loads
}

// argumentOf returns the value that a call of way gives to a parameter, or nil.
func argumentOf(param *ssa.Parameter, way []ssa.Instruction) ssa.Value {
	for _, step := range way {
		if call, ok := step.(ssa.CallInstruction); ok && call.Common().StaticCallee() == param.Parent() {
			if i := slices.Index(param.Parent().Params, param); i < len(call.Common().Args) {
				return call.Common().Args[i]
			}
		}
	}
	return nil
}

// doubtOfPointer returns the doubt that two accesses use the same pointer of each replaced field, or nil. The arguments are the steps to the
// accesses. same is false if no run uses the same pointer.
func (c *checker) doubtOfPointer(wayX, wayY []ssa.Instruction) (d *doubt, same bool) {
	ofX, ofY := c.fieldLoads(wayX), c.fieldLoads(wayY)
	for _, x := range ofX {
		i := slices.IndexFunc(ofY, func(y fieldLoad) bool { return x.key == y.key })
		if i < 0 {
			return samePointer, true
		}
		y := ofY[i]
		if x.load == y.load && wayX[0] != wayY[0] {
			continue // one iteration gives its pointer to both accesses
		}
		first, sameFirst, reaches := c.doubtOfReplace(x, y)
		if x.at != y.at && (!reaches || !sameFirst || first != nil) {
			second, sameSecond, reachesToo := c.doubtOfReplace(y, x)
			if reachesToo && (!reaches || !sameFirst || sameSecond && (second == nil || first == samePointer)) {
				first, sameFirst, reaches = second, sameSecond, true
			}
		}
		switch {
		case !reaches:
		case !sameFirst:
			return nil, false
		case d == nil:
			d = first
		}
	}
	if d == nil && len(ofX) == 0 && len(ofY) > 0 {
		return samePointer, true
	}
	return d, true
}

// doubtOfReplace returns the doubt that no store replaces the pointer of the load from before the load to. same is false if each way between
// them stores a new object. reaches is false if there is no way.
func (c *checker) doubtOfReplace(from, to fieldLoad) (d *doubt, same, reaches bool) {
	stores := slices.DeleteFunc(slices.Clone(c.replaced[from.key]), func(store *ssa.Store) bool { return ofOtherObject(store, from.load, from.at.Parent()) })
	replaces := func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(stores, func(store *ssa.Store) bool { return instr == store || runs(instr, store, maxStoreCalls) })
	}
	if replaces(from.at) || replaces(to.at) {
		return samePointer, true, true
	}
	if open, _, found := c.outcomes.WayInto(from.at, to.at, replaces, nil); found {
		if open == nil {
			return nil, true, true
		}
		return &doubt{open}, true, true
	}
	if _, _, found := c.outcomes.WayInto(from.at, to.at, nil, nil); !found {
		return nil, true, false
	}
	if from.at != from.load {
		return samePointer, true, true // the goroutine possibly loads the pointer only after the store
	}
	_, _, found := c.outcomes.WayInto(from.at, to.at, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		return ok && slices.Contains(stores, store) && isNewAfter(store.Val, from.at, store)
	}, nil)
	return samePointer, found, true
}

// ofOtherObject reports whether the store sets the field of a different object than the load reads. A function that makes an object sets the
// fields of a new one. fn is the examined function.
func ofOtherObject(store *ssa.Store, load *ssa.UnOp, fn *ssa.Function) bool {
	made, ok := engine.Origin(store.Addr.(*ssa.FieldAddr).X).(*ssa.Alloc)
	if !ok {
		return false
	}
	object, ok := engine.Origin(load.X.(*ssa.FieldAddr).X).(*ssa.Alloc)
	return ok && object != made || made.Parent() != fn && made.Parent() != load.Parent()
}

// isNewAfter reports whether each way from the instruction from to the instruction to makes the object v. A nil pointer leads to no object.
func isNewAfter(v ssa.Value, from, to ssa.Instruction) bool {
	v = engine.Origin(v)
	switch made := v.(type) {
	case *ssa.Slice:
		return isNewAfter(made.X, from, to)
	case *ssa.Alloc, *ssa.MakeSlice, *ssa.MakeMap, *ssa.MakeChan:
		return !engine.Reaches(from, to, func(instr ssa.Instruction) bool { return instr == v.(ssa.Instruction) }, nil)
	}
	return engine.IsNilConst(v)
}
