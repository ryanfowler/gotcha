package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkMissingSignals reports a goroutine that can return without a signal that
// other code waits for: a value on a channel, the close of a channel, or a call of
// WaitGroup.Done. The other code then waits forever.
func (c *checker) checkMissingSignals() {
	doneIn := c.callsDone()
	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				switch x := instr.(type) {
				case *ssa.MakeChan:
					c.checkMissingSend(fn, x)
				case *ssa.Go:
					c.checkMissingDone(fn, x, doneIn)
				}
			}
		}
	}
}

// checkMissingSend checks a channel that only fn and one goroutine use.
func (c *checker) checkMissingSend(fn *ssa.Function, mc *ssa.MakeChan) {
	u := inspectLocalChan(fn, mc)
	if u.escaped || len(u.gos) != 1 || len(u.recvOps) != 1 || len(u.selects) > 0 {
		return
	}
	g, recv := u.gos[0], u.recvOps[0].(*ssa.UnOp)
	if repeats(g.goInstr) || !engine.Reaches(g.goInstr, recv, never, nil) || !sameConditions(g.goInstr, recv) {
		return
	}
	uses := usesOf(g.goFn, g.goChan)
	onlyClose := false
	if repeats(recv) {
		// The loop of a range statement ends only if the goroutine closes the
		// channel.
		if !recv.CommaOk {
			return
		}
		onlyClose = true
	}
	signals := make(map[ssa.Instruction]bool)
	for _, use := range uses {
		if onlyClose && isSend(use) || onlyExamines(use) {
			continue
		}
		if repeats(use) {
			return // the number of iterations is not known
		}
		signals[use] = true
	}
	what := "a value on"
	if onlyClose {
		what = "the close of"
	}
	c.reportMissing(fn, g.goInstr, g.goFn, signals, g.goChan, recv.Pos(), what+" "+c.name(mc))
}

// checkMissingDone checks a goroutine that calls Done on some of its paths.
func (c *checker) checkMissingDone(fn *ssa.Function, start *ssa.Go, doneIn map[*ssa.Function]bool) {
	goFn := start.Call.StaticCallee()
	if goFn == nil || len(goFn.Blocks) == 0 || goFn.Pkg != fn.Pkg || c.skip(goFn.Pos()) {
		return
	}
	signals := make(map[ssa.Instruction]bool)
	var done ssa.CallInstruction
	var stores []*ssa.Store // the stores of a WaitGroup in a struct that other code gets
	for _, b := range goFn.Blocks {
		for _, instr := range b.Instrs {
			if store, ok := instr.(*ssa.Store); ok && isWaitGroup(store.Val.Type()) {
				if field, ok := store.Addr.(*ssa.FieldAddr); ok && passesOn(field) {
					stores = append(stores, store)
				}
			}
			// A function literal can call Done later.
			if lit, ok := instr.(*ssa.MakeClosure); ok && doneIn[lit.Fn.(*ssa.Function)] {
				signals[instr] = true
			}
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			if isWaitGroupCall(call.Common(), "Done") {
				if done != nil && !sameGroup(done, call) || repeats(call) {
					return
				}
				done = call
				signals[instr] = true
			} else if callee := call.Common().StaticCallee(); callee == nil && takesGroup(call.Common()) || callee != nil && (doneIn[callee] || takesGroup(call.Common())) {
				signals[instr] = true
			}
		}
	}
	if done != nil && !addsSometimes(start, done) && !addsItself(start, done) && !c.doneElsewhere(goFn, done) {
		// The code that gets the struct can call Done.
		for _, store := range stores {
			if groupOf(store.Val, start) == groupOf(done.Common().Args[0], start) {
				signals[store] = true
			}
		}
		c.reportMissing(fn, start, goFn, signals, done.Common().Args[0], token.NoPos, "WaitGroup.Done")
	}
}

// doneElsewhere reports whether a function that is not a goroutine calls Done on the field of done. The group
// then counts objects, such as the resources of a pool, and not only goroutines.
func (c *checker) doneElsewhere(goFn *ssa.Function, done ssa.CallInstruction) bool {
	field, ok := variableOf(done.Common().Args[0]).(*ssa.FieldAddr)
	if !ok {
		return false
	}
	return slices.ContainsFunc(c.prog.Funcs, func(fn *ssa.Function) bool {
		// The function of a goroutine usually defers the call.
		return fn != goFn && fn.Parent() == nil && slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
			return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
				call, ok := instr.(*ssa.Call)
				return ok && isWaitGroupCall(&call.Call, "Done") && sameStorage(variableOf(call.Call.Args[0]), field)
			})
		}) && !c.runsAsGoroutine(fn, maxGoroutineCalls)
	})
}

// maxGoroutineCalls is the largest number of calls that runsAsGoroutine follows.
const maxGoroutineCalls = 3

// runsAsGoroutine reports whether the package calls fn only in go statements, in function literals, and in
// functions that run only as a goroutine. depth is the number of calls to follow.
func (c *checker) runsAsGoroutine(fn *ssa.Function, depth int) bool {
	called := false
	for _, caller := range c.prog.Funcs {
		for _, b := range caller.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if !ok || call.Common().StaticCallee() != fn {
					continue
				}
				if _, start := instr.(*ssa.Go); !start && caller.Parent() == nil && (depth == 0 || !c.runsAsGoroutine(caller, depth-1)) {
					return false
				}
				called = true
			}
		}
	}
	return called
}

// passesOn reports whether other code can get the struct that has the field. If the
// struct is a local variable, the function must use the struct as a whole.
func passesOn(field *ssa.FieldAddr) bool {
	base := field.X
	for {
		outer, ok := base.(*ssa.FieldAddr)
		if !ok {
			break
		}
		base = outer.X
	}
	local, ok := base.(*ssa.Alloc)
	if !ok {
		return true
	}
	return slices.ContainsFunc(*local.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.FieldAddr:
			return false
		case *ssa.Store:
			return x.Val == ssa.Value(local)
		case *ssa.UnOp:
			return len(*x.Referrers()) > 0
		}
		return true
	})
}

// addsSometimes reports whether the starter calls Add before it starts a goroutine,
// but not each time. The goroutine then calls Done under the same condition:
//
//	if ctx != nil {
//		wg.Add(1)
//	}
//	go func() {
//		if ctx != nil {
//			defer wg.Done()
//		}
//	}()
func addsSometimes(start *ssa.Go, done ssa.CallInstruction) bool {
	fn := start.Parent()
	group := groupOf(done.Common().Args[0], start)
	return addBefore(start, group) != nil &&
		reachesFromEntry(fn, start, func(instr ssa.Instruction) bool { return addsTo(instr, group) }, nil)
}

// addsItself reports whether the goroutine always calls Add before it calls Done, and the
// starter does not call Add. The starter then expects no call of Done:
//
//	func (s *server) handle(c net.Conn) {
//		if s.closed() {
//			return
//		}
//		s.wg.Add(1)
//		defer s.wg.Done()
//	}
//
// The call of Add can be in a method such as s.begin().
//
// If a function starts itself, its call of Add is for its own call of Done.
func addsItself(start *ssa.Go, done ssa.CallInstruction) bool {
	group := groupOf(done.Common().Args[0], nil)
	adds := slices.ContainsFunc(done.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			return addsTo(instr, group) && engine.Dominates(instr, done)
		})
	})
	if !adds {
		return false
	}
	return start.Parent() == done.Parent() ||
		addBefore(start, groupOf(done.Common().Args[0], start)) == nil
}

// addBefore returns a call of Add for the group that can run before instr in its function, or nil.
func addBefore(instr ssa.Instruction, group any) ssa.Instruction {
	for _, b := range instr.Parent().Blocks {
		for _, add := range b.Instrs {
			if addsTo(add, group) && engine.MayPrecede(add, instr, nil) {
				return add
			}
		}
	}
	return nil
}

// addsTo reports whether instr calls Add for the group, or a function that calls Add for it. The
// name of a variable is not known in the called function, so there the group must be a field.
func addsTo(instr ssa.Instruction, group any) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	if callsAdd(call, group) {
		return true
	}
	callee := call.Call.StaticCallee()
	if _, variable := group.(ssa.Value); variable || callee == nil {
		return false
	}
	return slices.ContainsFunc(callee.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			inner, ok := instr.(*ssa.Call)
			return ok && callsAdd(inner, group)
		})
	})
}

// callsAdd reports whether call is a call of Add for the group.
func callsAdd(call *ssa.Call, group any) bool {
	return isWaitGroupCall(&call.Call, "Add") && groupOf(call.Call.Args[0], nil) == group
}

// groupOf returns a key for the WaitGroup that addr points to: the field, or the
// variable. If start is not nil, addr is in the function that start runs, and the
// key is that of the starter.
func groupOf(addr ssa.Value, start *ssa.Go) any {
	addr = variableOf(addr)
	if start != nil {
		switch x := addr.(type) {
		case *ssa.FreeVar:
			if lit, ok := start.Call.Value.(*ssa.MakeClosure); ok {
				addr = variableOf(lit.Bindings[slices.Index(x.Parent().FreeVars, x)])
			}
		case *ssa.Parameter:
			addr = variableOf(start.Call.Args[slices.Index(x.Parent().Params, x)])
		}
	}
	if field, ok := addr.(*ssa.FieldAddr); ok {
		if key, ok := engine.ResolveFieldKey(field); ok {
			return key
		}
	}
	return addr
}

// variableOf returns the address of the variable that v is loaded from, or v.
func variableOf(v ssa.Value) ssa.Value {
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		return load.X
	}
	return v
}

// reportMissing reports a return of goFn that no signal comes before. waited is
// the channel or the WaitGroup in goFn. If it is nil, no code waits.
func (c *checker) reportMissing(fn *ssa.Function, start *ssa.Go, goFn *ssa.Function, signals map[ssa.Instruction]bool, waited ssa.Value, wait token.Pos, what string) {
	var signal ssa.Instruction
	for _, b := range goFn.Blocks {
		for _, instr := range b.Instrs {
			if signals[instr] && (signal == nil || instr.Pos() < signal.Pos()) {
				signal = instr
			}
		}
	}
	if signal == nil || goFn.Blocks[0].Instrs[0] == signal {
		return
	}
	stop := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return signals[instr] || ok && isNoReturnCall(call)
	}
	nilEdges := edgesIfNil(goFn, waited)
	for i, arg := range start.Call.Args {
		if _, object := arg.(*ssa.Alloc); object && i < len(goFn.Params) {
			nilEdges = append(nilEdges, edgesIfNil(goFn, goFn.Params[i])...)
		}
	}
	skipped := slices.Concat(nilEdges, edgesIfUnset(start, goFn), edgesAfterServe(goFn))
	blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(skipped, edge{from, to}) }
	for _, b := range goFn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || unreachableBlock(b) || endsWithFailure(b) || !reachesFromEntry(goFn, ret, stop, blocked) {
			continue
		}
		pos := engine.PosOf(ret)
		evidence := []report.Evidence{
			{Pos: start.Pos(), Label: "the goroutine starts here"},
			{Pos: signal.Pos(), Label: "another path gives the signal here"},
			{Pos: pos, Label: "the goroutine can return here without the signal", Kind: report.StepConflict},
		}
		msg := fmt.Sprintf("the goroutine that starts at %s can return here without %s", c.at(start.Pos()), what)
		if wait.IsValid() {
			evidence = append(evidence, report.Evidence{Pos: wait, Label: "waits for the signal here", Kind: report.StepConflict})
			msg += ", and the wait at " + c.at(wait) + " then blocks forever"
		} else {
			msg += ", and a call of Wait then blocks forever"
		}
		c.emit(fn, report.RuleMissingSignal, pos, "missing-signal", "the goroutine can end without its signal", msg, evidence)
		return
	}
}

func never(ssa.Instruction) bool { return false }

func repeats(instr ssa.Instruction) bool { return engine.Reaches(instr, instr, never, nil) }

// reachesFromEntry reports whether a path from the start of fn leads to instr and
// executes no instruction for which stop returns true. The path does not take a
// blocked edge.
func reachesFromEntry(fn *ssa.Function, instr ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) bool {
	first := fn.Blocks[0].Instrs[0]
	return !stop(first) && (first == instr || engine.Reaches(first, instr, stop, blocked))
}

// edgesIfNil returns the edges that fn takes only if v is nil. v can also be the
// address of the variable or the field that holds the value, or one of its loads.
func edgesIfNil(fn *ssa.Function, v ssa.Value) []edge {
	var edges []edge
	variable := variableOf(v)
	for _, b := range fn.Blocks {
		for _, succ := range b.Succs {
			if f, ok := factAfter(b, succ); ok && f.isNilCheck() && f.holds {
				if tested := variableOf(f.x); tested == variable || sameVariable(tested, variable) {
					edges = append(edges, edge{b, succ})
				}
			}
		}
	}
	return edges
}

// edgesAfterServe returns the edges that fn takes only if a function such as http.ListenAndServe gives no
// error. These functions always give an error when they return.
func edgesAfterServe(fn *ssa.Function) []edge {
	var edges []edge
	for _, b := range fn.Blocks {
		for _, succ := range b.Succs {
			f, ok := factAfter(b, succ)
			if !ok || !f.isNilCheck() || !f.holds {
				continue
			}
			if call, ok := lastValue(f.x).(*ssa.Call); ok && alwaysFails(&call.Call) {
				edges = append(edges, edge{b, succ})
			}
		}
	}
	return edges
}

// lastValue returns the value that v loads, if the block of v stores this value before the load. Otherwise, it
// returns v.
func lastValue(v ssa.Value) ssa.Value {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return v
	}
	for _, instr := range load.Block().Instrs {
		if instr == ssa.Instruction(load) {
			break
		}
		if store, ok := instr.(*ssa.Store); ok && store.Addr == load.X {
			v = store.Val
		}
	}
	return v
}

// alwaysFails reports whether call runs an HTTP server. Such a call gives an error each time it returns.
func alwaysFails(call *ssa.CallCommon) bool {
	callee := call.StaticCallee()
	return isServerMethod(call, serveMethods...) ||
		callee != nil && callee.Pkg != nil && callee.Pkg.Pkg.Path() == "net/http" && slices.Contains(serveMethods, callee.Name())
}

// endsWithFailure reports whether the last call of the returning block b is a helper that
// stops the program if its argument is an error, as in check(err). A path to this call is then
// usually the path of a failure. This is not true if the code knows that the error is nil.
func endsWithFailure(b *ssa.BasicBlock) bool {
	for _, instr := range slices.Backward(b.Instrs) {
		if call, ok := instr.(*ssa.Call); ok {
			return slices.ContainsFunc(stoppingErrors(call.Call.StaticCallee()), func(i int) bool {
				err := call.Call.Args[i]
				return !engine.IsNilConst(err) && nilSince(err, b) == nil
			})
		}
	}
	return false
}

// stoppingErrors returns the indexes of the parameters of fn that are an error, and with which
// fn cannot return if the error is not nil.
func stoppingErrors(fn *ssa.Function) []int {
	if fn == nil || len(fn.Blocks) == 0 {
		return nil
	}
	noReturn := func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && isNoReturnCall(call)
	}
	var indexes []int
	for i, param := range fn.Params {
		if !isError(param.Type()) {
			continue
		}
		nilEdges := edgesIfNil(fn, param)
		blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(nilEdges, edge{from, to}) }
		returns := slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
			ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
			return ok && !unreachableBlock(b) && reachesFromEntry(fn, ret, noReturn, blocked)
		})
		if len(nilEdges) > 0 && !returns {
			indexes = append(indexes, i)
		}
	}
	return indexes
}

// edgesIfUnset returns the edges that goFn takes only if a flag is false, and the starter
// always sets this flag before it starts the goroutine:
//
//	s.running = true
//	s.wg.Add(1)
//	go func() {
//		if s.running {
//			defer s.wg.Done()
//		}
//	}()
func edgesIfUnset(start *ssa.Go, goFn *ssa.Function) []edge {
	var edges []edge
	for _, b := range goFn.Blocks {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			continue
		}
		load, ok := branch.Cond.(*ssa.UnOp)
		if !ok || load.Op != token.MUL {
			continue
		}
		if flag, ok := load.X.(*ssa.FieldAddr); ok && len(storesTo(goFn, flag, nil)) == 0 && isSetBefore(start, flag) {
			edges = append(edges, edge{b, b.Succs[1]})
		}
	}
	return edges
}

// isSetBefore reports whether flag, a field that the goroutine uses, is always true at start: one
// store always runs before start, and each store that can run before it gives true.
func isSetBefore(start *ssa.Go, flag *ssa.FieldAddr) bool {
	if object, ok := groupOf(flag.X, start).(*ssa.Alloc); ok && len(storesAt(object)) > 1 {
		return false // the variable can refer to different objects
	}
	always := false
	for _, store := range storesTo(start.Parent(), flag, start) {
		if !engine.MayPrecede(store, start, nil) {
			continue
		}
		value, ok := store.Val.(*ssa.Const)
		if !ok || value.Value == nil || !constant.BoolVal(value.Value) {
			return false
		}
		always = always || engine.Dominates(store, start)
	}
	return always
}

// storesAt returns the stores to the variable.
func storesAt(variable *ssa.Alloc) []*ssa.Store {
	var stores []*ssa.Store
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == variable {
			stores = append(stores, store)
		}
	}
	return stores
}

// storesTo returns the stores in fn to the bool field at addr. If start is not nil, addr is in
// the function that start runs, and fn is the starter. It returns nil if the object of the field
// is itself in a field, because two such objects can be different.
func storesTo(fn *ssa.Function, addr *ssa.FieldAddr, start *ssa.Go) []*ssa.Store {
	object, ok := groupOf(addr.X, start).(ssa.Value)
	if !ok {
		return nil
	}
	var stores []*ssa.Store
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			if to, ok := store.Addr.(*ssa.FieldAddr); ok && to.Field == addr.Field && groupOf(to.X, nil) == object {
				stores = append(stores, store)
			}
		}
	}
	return stores
}

// sameConditions reports whether the wait runs whenever the code after the start of
// the goroutine runs, so far as if statements decide it.
func sameConditions(start, wait ssa.Instruction) bool {
	known := make(map[*ssa.If]bool)
	engine.Conditions(start, func(branch *ssa.If, _ bool) { known[branch] = true })
	same := true
	engine.Conditions(wait, func(branch *ssa.If, _ bool) {
		// A loop around the wait is no condition on the goroutine.
		same = same && (known[branch] || engine.Reaches(wait, branch, never, nil))
	})
	return same
}

// usesOf returns the instructions of fn that use the channel ch: a value, or the
// address of the variable that holds it.
func usesOf(fn *ssa.Function, ch ssa.Value) []ssa.Instruction {
	var out []ssa.Instruction
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if v.Referrers() == nil {
			return
		}
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef:
			case *ssa.ChangeType:
				visit(x)
			case *ssa.UnOp:
				if x.Op == token.MUL {
					visit(x)
				} else {
					out = append(out, x)
				}
			default:
				out = append(out, ref)
			}
		}
	}
	visit(ch)
	return out
}

// onlyExamines reports whether instr compares a channel, or gets its length or
// capacity.
func onlyExamines(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.BinOp:
		return true
	case *ssa.Call:
		b, ok := x.Call.Value.(*ssa.Builtin)
		return ok && (b.Name() == "len" || b.Name() == "cap")
	}
	return false
}

func isSend(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.Send:
		return true
	case *ssa.Select:
		for _, st := range x.States {
			if st.Dir == types.SendOnly {
				return true
			}
		}
	}
	return false
}

// name returns the name of the variable that holds a new channel.
func (c *checker) name(mc *ssa.MakeChan) string {
	if refs := mc.Referrers(); refs != nil {
		for _, ref := range *refs {
			if store, ok := ref.(*ssa.Store); ok {
				if cell, ok := store.Addr.(*ssa.Alloc); ok && cell.Comment != "" {
					return cell.Comment
				}
			}
		}
	}
	return "the channel"
}

// callsDone returns the functions that call Done on a WaitGroup, themselves or in a
// function of the package that they call.
func (c *checker) callsDone() map[*ssa.Function]bool {
	out := make(map[*ssa.Function]bool)
	for changed := true; changed; {
		changed = false
		for _, fn := range c.prog.Funcs {
			if !out[fn] && callsAny(fn, out) {
				out[fn] = true
				changed = true
			}
		}
	}
	return out
}

func callsAny(fn *ssa.Function, known map[*ssa.Function]bool) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case ssa.CallInstruction:
				if isWaitGroupCall(x.Common(), "Done") {
					return true
				}
				if callee := x.Common().StaticCallee(); callee != nil && known[callee] {
					return true
				}
			case *ssa.MakeClosure:
				if known[x.Fn.(*ssa.Function)] {
					return true
				}
			}
		}
	}
	return false
}

func isWaitGroupCall(call *ssa.CallCommon, method string) bool {
	callee := call.StaticCallee()
	return callee != nil && callee.Name() == method && len(call.Args) > 0 && isWaitGroup(call.Args[0].Type())
}

// takesGroup reports whether a call gets a WaitGroup, and then can call Done. The
// methods of a WaitGroup that signal nothing do not count.
func takesGroup(call *ssa.CallCommon) bool {
	if isWaitGroupCall(call, "Wait") || isWaitGroupCall(call, "Go") {
		return false
	}
	if isWaitGroupCall(call, "Add") { // wg.Add(-1) is a signal
		n, known := intConstVal(call.Args[1])
		return !known || n < 0
	}
	for _, arg := range call.Args {
		if isWaitGroup(arg.Type()) {
			return true
		}
	}
	return false
}

func isWaitGroup(t types.Type) bool {
	ptr, ok := t.Underlying().(*types.Pointer)
	if !ok {
		return false
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "sync" && named.Obj().Name() == "WaitGroup"
}

// sameGroup reports whether two calls of Done use the same variable.
func sameGroup(a, b ssa.CallInstruction) bool {
	x, y := a.Common().Args[0], b.Common().Args[0]
	return x == y || sameStableCondExpr(x, y, 0)
}
