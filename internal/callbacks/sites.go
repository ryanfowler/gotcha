package callbacks

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// sites finds how the package runs the functions of the slots. It follows the calls from each goroutine that the package
// starts to the calls of the slots.
type sites struct {
	*Runs
	// events tells which goroutines the search follows: those for each event, or the other ones.
	events  bool
	reached map[*ssa.Function]facts.CallbackRun
	// own holds the parameters with an object that possibly only one run of the goroutine has. A function in such an object
	// can also be for this run only, such as the handler of a session.
	own map[*ssa.Parameter]bool
	// loops holds, for a function literal that is a goroutine for each event, the loop that starts it.
	loops map[*ssa.Function]map[*ssa.BasicBlock]bool
	// written holds the fields (engine.FieldKey) and the package variables (*ssa.Global) that the goroutines change, or whose
	// elements they change.
	written map[any]bool
	work    []*ssa.Function
	methods map[string][]*ssa.Function // the results of implementations
}

func newSites(r *Runs) *sites { return &sites{Runs: r, methods: make(map[string][]*ssa.Function)} }

// slots returns the known runs of the slots. All the goroutines that run the functions of a slot must agree.
func (s *sites) slots() []facts.CallbackSlot {
	calls := s.slotCalls()
	if len(calls) == 0 {
		return nil
	}
	ofEvents, ofOthers := s.runs(calls, true), s.runs(calls, false)
	var out []facts.CallbackSlot
	for slot := range calls {
		events, isEvent := ofEvents[slot]
		others, isOther := ofOthers[slot]
		run := events
		switch {
		case isEvent && isOther:
			run = 0
		case isOther:
			run = others
		}
		if run != 0 {
			out = append(out, facts.CallbackSlot{Slot: slot, Run: run})
		}
	}
	slices.SortFunc(out, func(a, b facts.CallbackSlot) int { return strings.Compare(a.Slot, b.Slot) })
	return out
}

// runs tells how the goroutines for each event, or the other ones, run the slots. A slot that these goroutines do not run is
// not in the result. The value is 0 if the runs do not agree.
func (s *sites) runs(calls map[string][]ssa.CallInstruction, events bool) map[string]facts.CallbackRun {
	s.follow(events)
	out := make(map[string]facts.CallbackRun)
	for slot, calls := range calls {
		var runs []facts.CallbackRun
		found := false
		for _, call := range calls {
			run := s.runAt(call)
			if !run.Has(facts.RunInGoroutine) || run.Has(facts.RunForEvents) != events {
				run = 0
			}
			found = found || run != 0
			if run != 0 && events && !s.sharedAt(call, call.Common().Value) {
				run = 0
			}
			runs = append(runs, run)
		}
		if !found {
			continue
		}
		run := runs[0]
		for _, next := range runs[1:] {
			run = run.Both(next)
		}
		if run != 0 && !events {
			run |= facts.RunInTurn // the slot can have many functions
		}
		out[slot] = run
	}
	return out
}

// slotCalls returns the calls of the functions of each slot.
func (s *sites) slotCalls() map[string][]ssa.CallInstruction {
	calls := make(map[string][]ssa.CallInstruction) // not those of other libraries, which other code can also call
	path := s.prog.SSA.Pkg.Pkg.Path()
	for _, fn := range s.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if !ok {
					continue
				}
				if slot := slotOfCall(call.Common()); slot != "" && InRepository(slot, path) {
					calls[slot] = append(calls[slot], call)
				}
			}
		}
	}
	return calls
}

// slotOfCall returns the slot of the function that a dynamic call runs, or "".
func slotOfCall(common *ssa.CallCommon) string {
	switch {
	case common.IsInvoke():
		return SlotOfMethod(common.Method)
	case common.StaticCallee() != nil:
		return ""
	}
	if name := slotOfType(common.Value.Type()); name != "" {
		return name
	}
	if load, ok := engine.Origin(common.Value).(*ssa.UnOp); ok {
		if field, ok := load.X.(*ssa.FieldAddr); ok {
			return slotOfField(field)
		}
	}
	return ""
}

// follow finds the functions that the goroutines run; see sites.events.
func (s *sites) follow(events bool) {
	s.events, s.written = events, make(map[any]bool)
	for known := -1; known < len(s.written); {
		known = len(s.written)
		s.search() // again if there are new writes, because they change what is shared
	}
}

func (s *sites) search() {
	s.reached = make(map[*ssa.Function]facts.CallbackRun)
	s.own = make(map[*ssa.Parameter]bool)
	s.loops = make(map[*ssa.Function]map[*ssa.BasicBlock]bool)
	for _, fn := range s.prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case ssa.CallInstruction:
					if !startsGoroutine(x) || engine.Joins(x) {
						s.give(x)
					} else {
						s.start(x)
					}
				case *ssa.MakeInterface:
					s.box(x)
				}
			}
		}
	}
	for i := 0; i < len(s.work); i++ {
		for _, b := range s.work[i].Blocks {
			s.noteWrites(b)
			for _, instr := range b.Instrs {
				if call, ok := instr.(ssa.CallInstruction); ok {
					s.call(call)
				}
			}
		}
	}
	s.work = nil
}

// noteWrites records the fields that the block changes, or whose elements it changes.
func (s *sites) noteWrites(b *ssa.BasicBlock) {
	for _, instr := range b.Instrs {
		var changed ssa.Value
		switch x := instr.(type) {
		case *ssa.Store:
			changed = x.Addr
			if element, ok := changed.(*ssa.IndexAddr); ok {
				changed = element.X
			}
		case *ssa.MapUpdate:
			changed = x.Map
		}
		if load, ok := changed.(*ssa.UnOp); ok {
			changed = load.X
		}
		if name := variable(changed); name != nil {
			s.written[name] = true
		}
	}
}

// variable returns the key of a field or a package variable in sites.written, or nil.
func variable(addr ssa.Value) any {
	switch x := addr.(type) {
	case *ssa.Global:
		return x
	case *ssa.FieldAddr:
		if key, ok := engine.ResolveFieldKey(x); ok {
			return key
		}
	}
	return nil
}

// start reaches the function that a goroutine starts with.
func (s *sites) start(call ssa.CallInstruction) {
	common := call.Common()
	loops := engine.LoopAround(call)
	for b := range loops {
		s.noteWrites(b)
	}
	if callee := common.StaticCallee(); engine.StartsArgument(callee) {
		s.reach(engine.FunctionOf(common.Args[len(common.Args)-1]), s.at(call)|facts.RunInGoroutine, func(int) bool { return false })
		return
	} else if callee != nil && callee.Parent() != nil {
		s.loops[callee] = loops
	}
	s.call(call)
}

// give reaches the functions that the package gives to a function of a dependency, which runs them in a goroutine.
func (s *sites) give(call ssa.CallInstruction) {
	common := call.Common()
	callee := common.StaticCallee()
	if callee == nil || callee.Pkg == s.prog.SSA.Pkg {
		return
	}
	for _, arg := range common.Args {
		if fn := engine.FunctionOf(arg); fn != nil {
			s.supply(fn, s.Use(arg, call))
		}
	}
}

// box reaches the methods of a value that a dependency runs in a goroutine, because the package converts the value to an
// interface of the dependency.
func (s *sites) box(box *ssa.MakeInterface) {
	iface, ok := box.Type().Underlying().(*types.Interface)
	if !ok {
		return
	}
	for method := range iface.Methods() {
		if run := s.Method(method); run != 0 {
			s.supply(s.methodOf(box.X.Type(), method), run)
		}
	}
}

// supply reaches a function that a goroutine of a dependency runs.
func (s *sites) supply(fn *ssa.Function, run facts.CallbackRun) {
	if run.Has(facts.RunInGoroutine) {
		s.reach(fn, run, func(int) bool { return false })
	}
}

// methodOf returns the method of the type t that a call of the interface method runs, or nil.
func (s *sites) methodOf(t types.Type, method *types.Func) *ssa.Function {
	obj, _, _ := types.LookupFieldOrMethod(t, true, method.Pkg(), method.Name())
	if fn, ok := obj.(*types.Func); ok {
		return s.prog.SSA.Pkg.Prog.FuncValue(fn.Origin())
	}
	return nil
}

// call reaches the functions of the package that a call in a goroutine runs, or that a go statement starts.
func (s *sites) call(call ssa.CallInstruction) {
	run, common := s.runAt(call), call.Common()
	callees, args := []*ssa.Function{engine.Declared(common.StaticCallee())}, common.Args
	if common.IsInvoke() {
		callees, args = s.implementations(common), append([]ssa.Value{common.Value}, args...)
	}
	for _, fn := range callees {
		s.reach(fn, run, func(i int) bool { return i < len(args) && !s.sharedAt(call, args[i]) })
	}
}

// runAt tells how the goroutines run the callee of call.
func (s *sites) runAt(call ssa.CallInstruction) facts.CallbackRun {
	if _, ok := call.(*ssa.Go); ok {
		if engine.Joins(call) {
			return 0
		}
		return s.at(call)
	}
	return s.reached[call.Parent()].Then(s.at(call))
}

// sharedAt reports whether v, which call uses, is shared. The loop that starts the goroutines can make an object for each of
// them.
func (s *sites) sharedAt(call ssa.CallInstruction, v ssa.Value) bool {
	if _, ok := call.(*ssa.Go); ok && engine.MadeIn(engine.LoopAround(call), v) {
		return false
	}
	return s.shared(v)
}

// reach adds a run of fn. own tells whether the object of a parameter is possibly for this run only.
func (s *sites) reach(fn *ssa.Function, run facts.CallbackRun, own func(param int) bool) {
	if fn == nil || run == 0 || run.Has(facts.RunForEvents) != s.events || fn.Pkg != s.prog.SSA.Pkg || len(fn.Blocks) == 0 {
		return
	}
	known, ok := s.reached[fn]
	if ok {
		if run = known.Both(run); run == 0 {
			return
		}
	}
	changed := !ok || run != known
	for i, p := range fn.Params {
		if !s.own[p] && own(i) {
			s.own[p] = true
			changed = true
		}
	}
	if changed {
		s.reached[fn] = run
		s.work = append(s.work, fn)
	}
}

// maxImplementations limits the methods that the search follows from one call.
const maxImplementations = 16

// implementations returns the methods of the package that a call through an interface can run.
func (s *sites) implementations(common *ssa.CallCommon) []*ssa.Function {
	iface, ok := common.Value.Type().Underlying().(*types.Interface)
	if !ok || slotOfCall(common) == "" {
		return nil
	}
	key := types.TypeString(common.Value.Type(), nil) + "." + common.Method.Name()
	if known, ok := s.methods[key]; ok {
		return known
	}
	var out []*ssa.Function
	scope := s.prog.SSA.Pkg.Pkg.Scope()
	for _, name := range scope.Names() {
		typ, ok := scope.Lookup(name).(*types.TypeName)
		if !ok || typ.IsAlias() || types.IsInterface(typ.Type()) {
			continue
		}
		ptr := types.NewPointer(typ.Type())
		if named, ok := typ.Type().(*types.Named); !ok || named.TypeParams().Len() > 0 || !types.Implements(ptr, iface) {
			continue
		}
		if fn := s.methodOf(ptr, common.Method); fn != nil {
			out = append(out, fn)
		}
	}
	if len(out) > maxImplementations {
		out = nil
	}
	s.methods[key] = out
	return out
}

// shared reports whether all the runs of the goroutine get v from an object that exists before them, such as the server.
func (s *sites) shared(v ssa.Value) bool { return s.sharedAfter(v, make(map[ssa.Value]bool)) }

// sharedAfter is shared for a search that already examines the values in seen.
func (s *sites) sharedAfter(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	if len(seen) > engine.MaxSteps {
		return false
	}
	seen[v] = true
	from := func(v ssa.Value) bool { return s.sharedAfter(v, seen) }
	switch x := v.(type) {
	case *ssa.Const, *ssa.Function:
		return true
	case *ssa.Global:
		return !s.written[x]
	case *ssa.Parameter:
		return !s.own[x]
	case *ssa.FreeVar:
		bound, ok := engine.CapturedValue(x)
		return ok && !engine.MadeIn(s.loops[x.Parent()], bound) && from(bound)
	case *ssa.Alloc:
		if s.reached[x.Parent()] == 0 {
			return true // the function that starts the goroutines makes it before them
		}
		for _, ref := range *x.Referrers() {
			switch ref := ref.(type) {
			case *ssa.UnOp, *ssa.DebugRef:
			case *ssa.Store:
				if ref.Addr != x || !from(ref.Val) {
					return false
				}
			default:
				return false
			}
		}
		return true
	case *ssa.FieldAddr:
		name := variable(x)
		return name != nil && !s.written[name] && from(x.X)
	case *ssa.UnOp:
		return from(x.X)
	case *ssa.IndexAddr:
		return from(x.X)
	case *ssa.Lookup:
		return from(x.X)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return s.resultShared(call, x.Index, from)
		}
		return from(x.Tuple)
	case *ssa.ChangeInterface:
		return from(x.X)
	case *ssa.ChangeType:
		return from(x.X)
	case *ssa.MakeInterface:
		return from(x.X)
	case *ssa.TypeAssert:
		return from(x.X)
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return !from(edge) })
	case *ssa.Call:
		return s.resultShared(x, 0, from)
	}
	return false
}

// resultShared reports whether a function of the package returns an object that is shared, as in mux.match(name).
func (s *sites) resultShared(call *ssa.Call, index int, shared func(ssa.Value) bool) bool {
	fn := engine.Declared(call.Call.StaticCallee())
	if fn == nil || s.reached[fn] == 0 {
		return false
	}
	found := false
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			if index >= len(ret.Results) || !shared(ret.Results[index]) {
				return false
			}
			found = true
		}
	}
	return found
}
