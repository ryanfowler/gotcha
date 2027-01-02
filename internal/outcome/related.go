package outcome

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file relates the conditions of one way that read the same state: two loads of one field, or two results of one call. The way then
// needs a value for both conditions:
//
//	if s.on {
//		if !s.on { // possibly no run gets here
//			s.count++
//		}
//	}

// WayInto looks for a run that gets from the instruction from to the instruction to, and runs no instruction for which stop is true. If
// from is nil, the run starts with the function. The conditions on the way have the necessary results if their values can occur; see
// sources. open is nil if each of them can, and needs then has the sources of the values. found is false if there is no way, also because
// the package never gives a condition the necessary result: then, to is dead code. The code of to has a use, so a call before it returns in
// some run. free is as for WayTo. stop and free can be nil.
func (r *Results) WayInto(from, to ssa.Instruction, stop func(ssa.Instruction) bool, free func(branch *ssa.If, holds bool) bool) (open *Open, needs []Source, found bool) {
	s := r.newSources()
	open, found = s.wayInto(from, to, stop, free)
	return open, s.needs, found
}

func (s *sources) wayInto(from, to ssa.Instruction, stop func(ssa.Instruction) bool, free func(branch *ssa.If, holds bool) bool) (open *Open, found bool) {
	w := Way{Stop: stop, Free: free, Start: Place{to.Parent().Blocks[0], 0}, into: to.Block()}
	if from != nil {
		w.Start = After(from)
	}
	end := func(instr ssa.Instruction) bool { return instr == to }
	fromStart := from == nil && stop == nil
	if fromStart {
		s.brief = true
		can, _ := s.getsTo(to.Block())
		if s.brief = false; can == Possible || s.exact && can == Impossible {
			return nil, can == Possible
		}
		s.needs = nil
	}
	passed := s.relatedOf(to.Parent())
	// The first walk takes each condition alone. It is much faster, because it has fewer places. A run that it finds can need two values of
	// one state, but if it finds none, there is none.
	open, found = search(s.r, w, end, struct{}{}, Steps[struct{}]{
		decide: func(branch *ssa.If, _ struct{}, d *draft, q question) [2]Possibility {
			return s.decide(passed, branch, "", d, q)
		},
	})
	if open != nil || !found {
		return open, found
	}
	if !passed.relates(to.Block()) {
		return s.disagreement(to.Block(), nil), true
	}
	s.needs = nil
	if fromStart {
		if can, _ := s.getsTo(to.Block()); can == Possible {
			return nil, true
		}
	}
	s.needs = nil
	state := ""
	if from != nil {
		if state, open = passed.around(from.Block(), to.Block()); open != nil {
			return open, true
		}
	}
	open, found = search(s.r, w, end, state, Steps[string]{
		Step: func(from, to *ssa.BasicBlock, state string) (string, bool) { return passed.with(state, from, to), true },
		decide: func(branch *ssa.If, state string, d *draft, q question) [2]Possibility {
			return s.decide(passed, branch, state, d, q)
		},
	})
	if open == nil && found {
		open = s.disagreement(to.Block(), nil)
	}
	return open, found
}

// relations has the branches of a function that read a state that a different branch also reads. The state of a way has one of these
// branches for each two bytes: two times the index of the block, and 1 more if the condition is false. It has only the branches that a
// later branch of the way needs.
type relations struct {
	fn      *ssa.Function
	origins map[int][]any // by the index of the block
	// uses tells for each such branch, by its index, from which blocks a run possibly gets to a branch that is related to it.
	uses map[int][]bool
}

// before reports whether the branch of the block i has a relation to that of the block j.
func (p *relations) before(i, j int) bool { return i != j && share(p.origins[i], p.origins[j]) }

// relates reports whether two branches from which a run possibly gets to the block to have a relation.
func (p *relations) relates(to *ssa.BasicBlock) bool {
	if len(p.origins) == 0 {
		return false
	}
	leads := leading(p.fn, func(b *ssa.BasicBlock) bool { return b == to })
	for i := range p.origins {
		if leads[i] && slices.ContainsFunc(p.fn.Blocks, func(b *ssa.BasicBlock) bool { return leads[b.Index] && p.before(i, b.Index) }) {
			return true
		}
	}
	return false
}

// resultsBefore returns the results of the earlier branches in passed that have a relation to branch.
func (p *relations) resultsBefore(branch *ssa.If, passed string) map[*ssa.If]bool {
	var results map[*ssa.If]bool
	for at := 0; at < len(passed); at += 2 {
		number := int(passed[at])<<8 | int(passed[at+1])
		if p.before(number>>1, branch.Block().Index) {
			if results == nil {
				results = make(map[*ssa.If]bool)
			}
			b := p.fn.Blocks[number>>1]
			results[b.Instrs[len(b.Instrs)-1].(*ssa.If)] = number&1 == 0
		}
	}
	return results
}

// maxRelated is the number of blocks of a function for which a state has an index of two bytes.
const maxRelated = 1 << 15

func (s *sources) relatedOf(fn *ssa.Function) *relations {
	return s.relationsIn(stack{fn: fn}, &s.r.related, s.originsOf)
}

// relatedWithErrors is relatedOf for a search that also goes into the calls whose errors the branches examine.
func (s *sources) relatedWithErrors(fn *ssa.Function) *relations {
	calls := s.calls
	if calls != nil && calls.fn != fn {
		calls = nil
	}
	return s.relationsIn(stack{fn: fn, up: calls}, &s.r.withErrors, func(cond ssa.Value) []any {
		state := s.stateOfCondition(cond)
		return append(slices.Clip(state), s.rootsOf(cond, calls, false)...)
	})
}

func (s *sources) relationsIn(key stack, all *sync.Map, stateOf func(cond ssa.Value) []any) *relations {
	fn := key.fn
	if known, ok := all.Load(key); ok {
		return known.(*relations)
	}
	known := &relations{fn: fn, origins: make(map[int][]any), uses: make(map[int][]bool)}
	if len(fn.Blocks) < maxRelated {
		origins, readers := make(map[int][]any), make(map[any][]int)
		for _, b := range fn.Blocks {
			if branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok {
				origins[b.Index] = stateOf(branch.Cond)
				for _, origin := range origins[b.Index] {
					readers[origin] = append(readers[origin], b.Index)
				}
			}
		}
		for i, own := range origins {
			related := make(map[int]bool)
			for _, origin := range own {
				for _, j := range readers[origin] {
					related[j] = true
				}
			}
			delete(related, i)
			if len(related) > 0 {
				known.origins[i] = own
				known.uses[i] = leading(fn, func(b *ssa.BasicBlock) bool { return related[b.Index] })
			}
		}
	}
	all.Store(key, known)
	return known
}

// with returns the state after the step from the block from to the block to.
func (p *relations) with(state string, from, to *ssa.BasicBlock) string {
	entry := ""
	if _, ok := p.origins[from.Index]; ok && len(from.Succs) == 2 && from.Succs[0] != from.Succs[1] && p.uses[from.Index][to.Index] {
		number := 2 * from.Index
		if to == from.Succs[1] {
			number++
		}
		entry = string([]byte{byte(number >> 8), byte(number)})
	} else if state == "" {
		return ""
	}
	var out strings.Builder
	for i := 0; i < len(state); i += 2 {
		other := state[i : i+2]
		index := (int(other[0])<<8 | int(other[1])) >> 1
		if index == from.Index || !p.uses[index][to.Index] {
			continue // an earlier iteration of a loop, or no later branch needs it
		}
		if entry != "" && other > entry {
			out.WriteString(entry)
			entry = ""
		}
		out.WriteString(other)
	}
	out.WriteString(entry)
	return out.String()
}

// earlier returns the part of the state with the branches that have a relation to branch.
func (p *relations) earlier(state string, branch *ssa.If) string {
	out := ""
	for at := 0; at < len(state); at += 2 {
		index := (int(state[at])<<8 | int(state[at+1])) >> 1
		if p.before(index, branch.Block().Index) {
			out += state[at : at+2]
		}
	}
	return out
}

// result is the result of a condition.
type result struct {
	cond  ssa.Value
	holds bool
}

// results returns the results of the branches in a state.
func (p *relations) results(state string) []result {
	var out []result
	for at := 0; at < len(state); at += 2 {
		number := int(state[at])<<8 | int(state[at+1])
		b := p.fn.Blocks[number>>1]
		out = append(out, result{b.Instrs[len(b.Instrs)-1].(*ssa.If).Cond, number&1 == 0})
	}
	return out
}

// around returns the state of a run that gets to the block from: the results of the conditions around it. open is a later branch on the way
// to the block to whose condition has a relation to a call before from, if the runs to from get different results of this call.
func (p *relations) around(from, to *ssa.BasicBlock) (state string, open *Open) {
	leads, after := leading(p.fn, func(b *ssa.BasicBlock) bool { return b == from }), leading(p.fn, func(b *ssa.BasicBlock) bool { return b == to })
	var blocks []*ssa.BasicBlock
	for b := from; b != nil; b = b.Idom() {
		blocks = append(blocks, b)
	}
	slices.Reverse(blocks)
	for _, b := range p.fn.Blocks {
		if _, ok := p.origins[b.Index]; !ok || b == from || !leads[b.Index] || slices.Contains(blocks, b) && leads[b.Succs[0].Index] != leads[b.Succs[1].Index] {
			continue
		}
		if !hasCall(b.Instrs[len(b.Instrs)-1].(*ssa.If).Cond, make(map[ssa.Value]bool)) {
			continue // the walk knows the results of such a condition
		}
		for _, later := range p.fn.Blocks {
			if !after[later.Index] || !p.before(b.Index, later.Index) || !leadsTo(from, later) {
				continue
			}
			// If each result leads to the block to, the way does not need one of them.
			if holds := after[later.Succs[0].Index]; holds != after[later.Succs[1].Index] {
				return "", &Open{Branch: later.Instrs[len(later.Instrs)-1].(*ssa.If), Holds: holds}
			}
		}
	}
	for _, b := range blocks[:len(blocks)-1] {
		if _, ok := p.origins[b.Index]; !ok {
			continue
		}
		for i, succ := range b.Succs {
			if leads[succ.Index] && !leads[b.Succs[1-i].Index] {
				state = p.with(state, b, succ)
			}
		}
	}
	return state, nil
}

// hasCall reports whether a result of a function, but not of a builtin one, is a part of the condition v. seen has the parts
// that the search already examined: they have none.
func hasCall(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	call, ok := v.(*ssa.Call)
	if ok {
		if _, isBuiltin := call.Call.Value.(*ssa.Builtin); !isBuiltin {
			return true
		}
	}
	return slices.ContainsFunc(operandsOf(v), func(part ssa.Value) bool { return hasCall(part, seen) })
}

// decide tells for each step after branch if the value that its condition needs can occur. state has the earlier results.
func (s *sources) decide(p *relations, branch *ssa.If, state string, d *draft, q question) [2]Possibility {
	none := [2]Possibility{Unclear, Unclear}
	key := d.terms[q.about].key
	if q.known != unknown || !d.isFree(q) {
		return none
	}
	if key.op == opRequest {
		if q.ask == asksEqual && strings.HasPrefix(key.s, partEnv) && s.r.isUserOf(key.s, true) {
			return [2]Possibility{Possible, Possible}
		}
		return none // see isAboutRequest
	}
	for _, part := range []int{key.a, key.b} {
		if part != 0 && d.terms[part].key.op == opRequest {
			return none // see isAboutRequest
		}
	}
	cond, isTrue := engine.PeelNot(branch.Cond, true)
	if _, ok := cond.(*ssa.Phi); ok { // the way knows which value it is
		if q.ask != asksTruth || key.op != opValue || !isBool(key.v.Type()) {
			return none
		}
		cond, isTrue = key.v, !q.inverse
	}
	if isFromRequest(cond) {
		return none
	}
	earlier := p.earlier(state, branch)
	if step, list := iterationOf(cond); list != nil && isTrue {
		// The first iteration needs an element, and the loop ends after the last one.
		b := branch.Block()
		var can [2]Possibility
		for i, op := range []token.Token{token.GTR, token.EQL} {
			if i == 1 && leadsTo(b.Succs[step], b) {
				can[1-step] = Possible
				break
			}
			found := s.lengthAfter(p, list, op, earlier)
			if can[(step+i)%2] = max(found.can, Unclear); found.can == Possible {
				s.needs = slices.Concat(s.needs, found.needs)
			}
		}
		return can
	}
	var can [2]Possibility
	for i := range can {
		found := s.condition(p, cond, (i == 0) == isTrue, earlier)
		if can[i] = found.can; can[i] == Possible {
			s.needs = slices.Concat(s.needs, found.needs)
		}
	}
	return can
}

// condition tells if cond can have the result holds after the earlier branches of the way.
func (s *sources) condition(p *relations, cond ssa.Value, holds bool, earlier string) source {
	cond, holds = engine.PeelNot(cond, holds)
	key := asked{v: cond, want: strconv.FormatBool(holds) + earlier, in: s.calls, now: s.now}
	known, ok := s.known(key)
	if !ok {
		inner := s.inside(s.calls)
		known = costed{source: inner.examine(p, cond, holds, earlier)}
		known.low = inner.low
		s.keep(key, known)
	}
	if known.low {
		s.setLow()
	}
	return known.source
}

func (s *sources) examine(p *relations, cond ssa.Value, holds bool, earlier string) source {
	v, want, isTest := testOf(cond, holds)
	if earlier != "" {
		known, ok := s.after(p, v, earlier)
		if !ok || !isTest {
			return give(Unclear)
		}
		want = append(want, known...)
	}
	var found source
	if isTest {
		found = s.value(v, want)
	} else {
		found = s.comparison(cond.(*ssa.BinOp), holds)
	}
	if found.can == Possible {
		found.needs = slices.Concat(found.needs, s.needs)
	} else if found.can == Impossible && len(want) > 1 {
		found.can = Unclear // the state can change between the two conditions
	}
	return found
}

// startsRange reports whether the condition of the block b starts an iteration of a statement such as for range list. The block has a different
// name if the statement has at most one iteration.
func startsRange(b *ssa.BasicBlock) bool {
	return b.Comment == "rangeindex.loop" || len(b.Succs) == 2 && b.Succs[0].Comment == "rangeindex.body"
}

// after returns the tests that v fulfills after the earlier branches of the way. ok is false if one of them tells something else about v.
func (s *sources) after(p *relations, v ssa.Value, earlier string) (known []test, ok bool) {
	for _, e := range p.results(earlier) {
		other, tests, ok := testOf(e.cond, e.holds)
		switch {
		case v != nil && s.isFree(v, e.cond, e.holds):
		case !ok || v == nil:
			return nil, false
		case s.areSeparate(other, v):
			// The way knows a field of a different struct.
		case sameExpression(other, v):
			known = append(known, tests...)
		case isElementOf(v, other) && fitsAll(tests, 1):
			// The list has an element, and this tells nothing about the element.
		case !s.isSibling(other, v, tests):
			return nil, false
		}
	}
	return known, true
}

// isFree reports whether v can still have each of its values if cond has the result holds, because v depends only on data about which cond
// tells nothing: the elements of the list of a loop, or of a list from a call that gives no error. The list itself does not count, because
// some functions give an error if there is no element.
//
//	files, err := os.ReadDir(dir)
//	if err != nil {
//		return err
//	}
//	for _, file := range files {
//		if isLog(file) {
func (s *sources) isFree(v, cond ssa.Value, holds bool) bool {
	var examined []any
	var isList func(ssa.Value) bool
	if _, list := iterationOf(cond); list != nil && holds {
		examined = s.originsOf(list)
		isList = func(x ssa.Value) bool { return sameExpression(x, list) }
	} else if s.isOutsideSuccess(cond, holds) {
		peeled, _ := engine.PeelNot(cond, holds)
		test, _ := errorTestOf(peeled)
		call := callOf(engine.LastValue(test.err))
		examined = s.originsOf(call)
		isList = func(x ssa.Value) bool {
			from, _ := resultOf(x)
			return from == call
		}
	} else {
		return false
	}
	others := originsOf(v, func(x ssa.Value) bool {
		switch x := x.(type) {
		case *ssa.IndexAddr:
			return isList(x.X)
		case *ssa.Next:
			return isList(x.Iter.(*ssa.Range).X)
		}
		return false
	})
	return !share(examined, others) && every(others, func(origin any) bool {
		// A variable can have the value that cond examines.
		switch x := origin.(type) {
		case callOrigin, unfollowed: // the origins also have the callOrigin of an unfollowed call, or of the call around it
			return true
		case *ssa.Parameter:
			return x.Parent() != cond.Parent() // of a function that v calls
		}
		return false
	})
}

// areSeparate reports whether a and b are fields of two struct parameters, or two fields of one, or fields of two objects. Code of other
// packages can call the function with any value for each of them.
func (s *sources) areSeparate(a, b ssa.Value) bool {
	return s.areCopiedFields(a, b) || s.areOfTwoObjects(a, b)
}

func (s *sources) areCopiedFields(a, b ssa.Value) bool {
	x, fieldsX := copiedParameter(a)
	y, fieldsY := copiedParameter(b)
	if x == nil || y == nil || x.Parent() != y.Parent() || x == y && slices.Equal(fieldsX, fieldsY) {
		return false
	}
	_, known := s.r.prog.CallsOf(x.Parent())
	return !known
}

// areOfTwoObjects reports whether a and b are fields of the objects of two pointer parameters, or the lengths of such fields, and code of
// other packages can select both objects and both fields. The function must not show both objects to code that can relate them:
//
//	func (s *Store) Merge(other *Store) {
//		if s.Closed && !other.Closed { // some run gets here
func (s *sources) areOfTwoObjects(a, b ssa.Value) bool {
	loadA, x := fieldOfParameter(a)
	loadB, y := fieldOfParameter(b)
	if x == nil || y == nil || x == y || x.Parent() != y.Parent() || !s.r.isCallable(x.Parent()) {
		return false
	}
	isFree := func(load *ssa.UnOp, x *ssa.Parameter) bool {
		if _, _, known := s.argument(x); known {
			return false // the objects of this call
		}
		place := loadedPlace(load)
		return place != nil && !s.isCopied(place) && s.unchangedBefore(place, load)
	}
	if showsObject(x) && showsObject(y) || !isFree(loadA, x) || !isFree(loadB, y) {
		return false
	}
	defer func(before []Source) { s.needs = before }(s.needs)
	return s.outside(a) && s.outside(b)
}

// fieldOfParameter returns the load of a field of the object of a pointer parameter, for its value or its length v. The result is nil for a
// different value.
func fieldOfParameter(v ssa.Value) (load *ssa.UnOp, x *ssa.Parameter) {
	if isLength(v) {
		v = v.(*ssa.Call).Call.Args[0]
	}
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil, nil
	}
	addr := load.X
	for field, ok := addr.(*ssa.FieldAddr); ok; field, ok = addr.(*ssa.FieldAddr) {
		addr = field.X
	}
	if addr == load.X {
		return nil, nil
	}
	x, _ = addr.(*ssa.Parameter)
	return load, x
}

// showsObject reports whether the function possibly gives other code the address of an object or of a part of it, or compares the address. Two
// functions can relate two objects if each of them gets one:
//
//	remember(a)
//	if isLast(b) { // only if a is b
//
// A deferred call runs too late for this, and the methods of sync and sync/atomic do not keep the address of a lock or a counter.
func showsObject(addr ssa.Value) bool {
	return !every(*addr.Referrers(), func(ref ssa.Instruction) bool {
		switch ref := ref.(type) {
		case *ssa.DebugRef, *ssa.Defer:
			return true
		case *ssa.FieldAddr:
			return !showsObject(ref)
		case *ssa.IndexAddr:
			return !showsObject(ref)
		case *ssa.UnOp:
			return !isParameter(addr) // a copy of the complete object can change the other one
		case *ssa.Store:
			return ref.Val != addr && !isParameter(addr)
		case *ssa.BinOp:
			return engine.IsNilConst(ref.X) || engine.IsNilConst(ref.Y)
		case ssa.CallInstruction:
			callee := ref.Common().StaticCallee()
			return fromStandard(callee) && callee.Signature.Recv() != nil && slices.Index(ref.Common().Args, addr) == 0 &&
				!slices.Contains(ref.Common().Args[1:], addr) && strings.HasPrefix(objectOf(callee).Pkg().Path(), "sync")
		}
		return false
	})
}

// copiedParameter returns the struct parameter from which the code copied the value v, and the path of fields in it, or nil.
func copiedParameter(v ssa.Value) (*ssa.Parameter, []int) {
	variable, fields, ok := engine.UnchangedVariable(v)
	if !ok {
		return nil, nil
	}
	original, fields := originalOf(variable, fields)
	parameter, _ := original.(*ssa.Parameter)
	return parameter, fields
}

// isElementOf reports whether v is an element of a list, and size the length of this list.
func isElementOf(v, size ssa.Value) bool {
	call, ok := size.(*ssa.Call)
	load, ok2 := v.(*ssa.UnOp)
	if !ok || !ok2 || load.Op != token.MUL {
		return false
	}
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	element, ok2 := load.X.(*ssa.IndexAddr)
	return ok && ok2 && builtin.Name() == "len" && sameExpression(element.X, call.Call.Args[0])
}

func fitsAll(want []test, n int64) bool { return fits(constant.MakeInt64(n), want) == Possible }

// iterationOf returns the list, or the map, for the condition of a statement such as for range list, and the step to an iteration.
func iterationOf(cond ssa.Value) (step int, list ssa.Value) {
	switch x := cond.(type) {
	case *ssa.BinOp:
		if call, ok := x.Y.(*ssa.Call); ok && x.Op == token.LSS && startsRange(x.Block()) {
			if builtin, ok := call.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
				return 0, call.Call.Args[0]
			}
		}
	case *ssa.Extract:
		if next, ok := x.Tuple.(*ssa.Next); ok && !next.IsString && x.Index == 0 {
			if iter, ok := next.Iter.(*ssa.Range); ok {
				return 0, iter.X
			}
		}
	}
	return 0, nil
}

// isSibling notes what the way knows about other, if v and other are two results of one call. v can also be the length of a result.
func (s *sources) isSibling(other, v ssa.Value, known []test) bool {
	if call, ok := v.(*ssa.Call); ok {
		if builtin, ok := call.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "len" {
			v = call.Call.Args[0]
		}
	}
	a, okA := other.(*ssa.Extract)
	b, okB := v.(*ssa.Extract)
	if !okA || !okB || a.Index == b.Index || !sameExpression(a.Tuple, b.Tuple) {
		return false
	}
	s.earlier = append(s.earlier, sibling{a.Tuple, a.Index, known})
	return true
}

// maxCalled is the number of calls through which originsOf looks for the state that a function reads.
const maxCalled = 2

func (s *sources) originsOf(v ssa.Value) []any { return s.r.originsOf(v) }

func (r *Results) originsOf(v ssa.Value) []any {
	if known, ok := r.origins.Load(v); ok {
		return known.([]any)
	}
	origins := originsOf(v, nil)
	r.origins.Store(v, origins)
	return origins
}

// originsOf returns the state from which the code calculates v: the places that it reads, the values that calls give, and parameters. The
// parts of v for which skip is true do not count; skip can be nil.
func originsOf(v ssa.Value, skip func(ssa.Value) bool) []any {
	var origins []any
	add := func(origin any) {
		if !slices.Contains(origins, origin) {
			origins = append(origins, origin)
		}
	}
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value, depth int)
	visit = func(v ssa.Value, depth int) {
		if seen[v] || len(seen) > maxValues || skip != nil && skip(v) {
			return
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.UnOp:
			if place := loadedPlace(x); place != nil {
				add(place)
				return
			}
			if x.Op == token.MUL {
				if local := localOf(captured(x.X)); local != nil {
					add(local)
					return
				}
			}
			visit(x.X, depth)
		case *ssa.Field:
			add(fieldOfValue(x))
		case *ssa.BinOp:
			visit(x.X, depth)
			visit(x.Y, depth)
			if _, isMap := x.X.Type().Underlying().(*types.Map); isMap && x.X.Referrers() != nil {
				for _, use := range *x.X.Referrers() { // a map with an entry is not nil
					if lookup, ok := use.(*ssa.Lookup); ok {
						add(originOfLookup(lookup))
					}
				}
			}
		case *ssa.Extract:
			if call, ok := x.Tuple.(*ssa.Call); ok {
				visit(call, depth)
			} else if next, ok := x.Tuple.(*ssa.Next); ok && x.Index == 0 && !next.IsString {
				visit(next.Iter.(*ssa.Range).X, depth) // the map decides if there is an element
			} else if lookup, ok := x.Tuple.(*ssa.Lookup); ok {
				add(originOfLookup(lookup))
			} else {
				add(x.Tuple)
			}
		case *ssa.Lookup:
			add(originOfLookup(x))
			visit(x.X, depth)
			visit(x.Index, depth)
		case *ssa.Phi:
			for _, edge := range x.Edges {
				visit(edge, depth)
			}
		case *ssa.Call:
			if place := atomicLoad(x); place != nil {
				add(place)
				if local, ok := place.(*ssa.Alloc); ok {
					for _, use := range *local.Referrers() { // flag.Store(on): the variable keeps the value of on
						if change, ok := use.(*ssa.Call); ok && change != x {
							for _, arg := range change.Call.Args {
								visit(arg, depth)
							}
						}
					}
				}
				return
			}
			if isUnfollowed(x, depth) {
				add(unfollowed{x})
			}
			if callee := x.Call.StaticCallee(); callee == nil {
				add(callOrigin{callName(x), constantsIn(x)})
			} else if _, ok := x.Call.Value.(*ssa.Builtin); !ok {
				add(callOrigin{callee, constantsIn(x)})
				if callee.Package() == x.Parent().Package() && depth < maxCalled {
					for _, b := range callee.Blocks {
						for _, instr := range b.Instrs {
							if load, ok := instr.(*ssa.UnOp); ok && load.Op == token.MUL {
								if place := loadedPlace(load); place != nil {
									add(place)
								}
							} else if call, ok := instr.(*ssa.Call); ok {
								visit(call, depth+1)
							} else if late, ok := instr.(*ssa.Defer); ok && isUnfollowed(late, maxCalled) {
								add(unfollowed{late}) // it can change the result
							}
						}
					}
				}
			}
			for _, arg := range x.Call.Args {
				visit(arg, depth)
			}
		case *ssa.Parameter:
			if _, isPointer := x.Type().Underlying().(*types.Pointer); !isPointer {
				add(x)
			}
		case *ssa.Const:
		case *ssa.Global:
			add(x) // the code reads a field of a struct without a name in it
		default:
			for _, operand := range operandsOf(v) {
				visit(operand, depth)
			}
		}
	}
	visit(v, 0)
	return origins
}

// localOf returns the local struct variable of which addr is a part, or nil.
func localOf(addr ssa.Value) *ssa.Alloc {
	for {
		switch x := addr.(type) {
		case *ssa.FieldAddr:
			addr = x.X
		case *ssa.Alloc:
			return x
		default:
			return nil
		}
	}
}

// lookupOrigin is the entry of a map with a key: one lookup can tell if there is an entry, and a different one can give its value.
type lookupOrigin struct{ list, key any }

func originOfLookup(x *ssa.Lookup) lookupOrigin {
	identity := func(v ssa.Value) any {
		switch x := v.(type) {
		case *ssa.Const:
			return x.String()
		case *ssa.UnOp:
			if place := loadedPlace(x); place != nil {
				return place
			}
		}
		return v
	}
	return lookupOrigin{identity(x.X), identity(x.Index)}
}

// callOrigin is a function or a method with the constants in its arguments: data.GetOk("name") and data.GetOk("period") give different
// data.
type callOrigin struct {
	name      any
	constants string
}

// unfollowed is a call that possibly reads state that originsOf does not find: the function is not known, it is behind too many calls, or it
// gets the state through a function literal or a pointer.
type unfollowed struct{ call ssa.CallInstruction }

func isUnfollowed(call ssa.CallInstruction, depth int) bool {
	common, callee := call.Common(), call.Common().StaticCallee()
	if callee == nil { // the text of an error decides nothing
		_, isBuiltin := common.Value.(*ssa.Builtin)
		return !isBuiltin && !(common.IsInvoke() && isError(common.Value.Type()))
	}
	hasBody := len(callee.Blocks) > 0
	return hasBody && (depth == maxCalled || len(callee.FreeVars) > 0) || slices.ContainsFunc(common.Args, func(arg ssa.Value) bool {
		switch arg.(type) {
		case *ssa.FieldAddr, *ssa.Alloc, *ssa.Slice:
			return hasBody
		case *ssa.MakeClosure:
			return true
		}
		return false
	})
}

func constantsIn(call *ssa.Call) string {
	text := ""
	for i, arg := range call.Call.Args {
		if boxed, ok := arg.(*ssa.MakeInterface); ok {
			arg = boxed.X
		}
		if k, ok := arg.(*ssa.Const); ok && k.Value != nil {
			text += strconv.Itoa(i) + " " + k.Value.ExactString() + " "
		}
	}
	return text
}

// callName identifies the method or the function value of a call that has no known function.
func callName(call *ssa.Call) any {
	if call.Call.IsInvoke() {
		return call.Call.Method
	}
	return call.Call.Value
}

func share(a, b []any) bool {
	return slices.ContainsFunc(a, func(origin any) bool { return slices.Contains(b, origin) })
}

// tuplesOf returns the calls of which v is a result.
func tuplesOf(v ssa.Value) []any {
	if result, ok := v.(*ssa.Extract); ok {
		return []any{result.Tuple}
	}
	return nil
}

// sameExpression reports whether a and b read the same state in the same way. They have the same value if no code changes the state between
// them.
func sameExpression(a, b ssa.Value) bool { return new(comparer).same(a, b) }

// possiblySame reports whether a and b are the same expression if each two loads of one field are from one object. A search that needs two
// different values must ask this: two pointers can have the same object.
func possiblySame(a, b ssa.Value) bool { return (&comparer{anyObject: true}).same(a, b) }

// comparer compares two expressions, part by part.
type comparer struct {
	// anyObject tells that the object of a field does not count.
	anyObject bool
	// argument returns the value that a call gives to a parameter, or nil. It can be nil: a parameter is then only itself.
	argument func(*ssa.Parameter) ssa.Value
	// seen has the pairs of calls that the search already examined. Such a pair is the same: the first different pair ends the search.
	seen map[[2]*ssa.Call]bool
}

func (c *comparer) same(a, b ssa.Value) bool {
	if a, b = c.origin(a), c.origin(b); a == b {
		return true
	}
	switch x := a.(type) {
	case *ssa.Const:
		y, ok := b.(*ssa.Const)
		return ok && (sameConstant(x, y) || x.Value == nil && y.Value == nil)
	case *ssa.UnOp:
		y, ok := b.(*ssa.UnOp)
		if !ok || x.Op != y.Op {
			return false
		}
		if place := loadedPlace(x); place != nil {
			return place == loadedPlace(y) && (c.anyObject || c.sameObject(x.X, y.X))
		}
		return c.same(x.X, y.X)
	case *ssa.FieldAddr:
		y, ok := b.(*ssa.FieldAddr)
		return ok && x.Field == y.Field && c.same(x.X, y.X)
	case *ssa.Extract:
		y, ok := b.(*ssa.Extract)
		return ok && x.Index == y.Index && c.same(x.Tuple, y.Tuple)
	case *ssa.Call:
		y, ok := b.(*ssa.Call)
		if !ok || len(x.Call.Args) != len(y.Call.Args) || callName(x) != callName(y) && !sameBuiltin(x, y) {
			return false
		}
		if c.seen[[2]*ssa.Call{x, y}] {
			return true
		}
		if c.seen == nil {
			c.seen = make(map[[2]*ssa.Call]bool)
		}
		c.seen[[2]*ssa.Call{x, y}] = true
		for i, arg := range x.Call.Args {
			if !c.same(arg, y.Call.Args[i]) {
				return false
			}
		}
		return !x.Call.IsInvoke() || c.same(x.Call.Value, y.Call.Value)
	}
	return false
}

// sameObject is same for the address of a field, and for the values that lead to its object. It also knows the elements of lists and maps.
func (c *comparer) sameObject(a, b ssa.Value) bool {
	if a, b = c.origin(a), c.origin(b); a == b {
		return true
	}
	switch x := a.(type) {
	case *ssa.FieldAddr:
		y, ok := b.(*ssa.FieldAddr)
		return ok && x.Field == y.Field && c.sameObject(x.X, y.X)
	case *ssa.UnOp:
		y, ok := b.(*ssa.UnOp)
		return ok && x.Op == token.MUL && y.Op == token.MUL && c.sameObject(x.X, y.X)
	case *ssa.IndexAddr:
		y, ok := b.(*ssa.IndexAddr)
		return ok && c.sameObject(x.X, y.X) && c.sameObject(x.Index, y.Index)
	case *ssa.Lookup:
		y, ok := b.(*ssa.Lookup)
		return ok && c.sameObject(x.X, y.X) && c.sameObject(x.Index, y.Index)
	case *ssa.Extract:
		y, ok := b.(*ssa.Extract)
		return ok && x.Index == y.Index && c.sameObject(x.Tuple, y.Tuple)
	case *ssa.TypeAssert:
		y, ok := b.(*ssa.TypeAssert)
		return ok && types.Identical(x.AssertedType, y.AssertedType) && c.sameObject(x.X, y.X)
	case *ssa.Call:
		// Each call can make a new object, as newConfig() does.
		if engine.Deref(x.Type()) != x.Type() {
			return false
		}
	case *ssa.BinOp: // the index of an element
		y, ok := b.(*ssa.BinOp)
		return ok && x.Op == y.Op && c.sameObject(x.X, y.X) && c.sameObject(x.Y, y.Y)
	}
	return c.same(a, b)
}

// origin returns the value that v gets from outside of its function: from a call, or from the function around a literal. Otherwise it returns v.
func (c *comparer) origin(v ssa.Value) ssa.Value {
	for v = captured(v); c.argument != nil; v = captured(v) {
		p, ok := v.(*ssa.Parameter)
		if !ok {
			break
		}
		arg := c.argument(p)
		if arg == nil {
			break
		}
		v = arg
	}
	return v
}

// captured returns the variable of an outer function for one that a function literal captures, or v.
func captured(v ssa.Value) ssa.Value {
	if variable, ok := engine.Variable(v); ok {
		return variable
	}
	return v
}

func sameBuiltin(x, y *ssa.Call) bool {
	a, okA := x.Call.Value.(*ssa.Builtin)
	b, okB := y.Call.Value.(*ssa.Builtin)
	return okA && okB && a.Name() == b.Name()
}
