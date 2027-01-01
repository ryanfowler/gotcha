package resource

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckGoroutineLeaks reports goroutines that perform blocking sends on a
// local channel while the spawning function can return without receiving
// enough values to unblock them (for example, an unbuffered channel on an
// early return or select timeout, multiple goroutines racing into a smaller
// buffer, or a goroutine sending more values than the buffer holds). Only the
// sends that each run of the goroutine makes are counted. A send that only
// some runs make is examined alone; see checkSend.
func CheckGoroutineLeaks(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		// The goroutines of a command stop when the command stops.
		if fn.Name() == "main" && fn.Parent() == nil && c.Pass.Pkg.Name() == "main" {
			continue
		}
		if len(fn.Blocks) == 0 || c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				mc, ok := instr.(*ssa.MakeChan)
				if !ok {
					continue
				}
				chanCap, ok := constChanCap(mc)
				if !ok {
					continue
				}
				checkLocalChanLeak(c, fn, mc, chanCap)
			}
		}
	}
}

func constChanCap(mc *ssa.MakeChan) (int, bool) {
	if mc.Size == nil {
		return 0, true
	}
	k, ok := mc.Size.(*ssa.Const)
	if !ok || k.Value == nil {
		return 0, false
	}
	n, ok := constant.Int64Val(k.Value)
	if !ok || n < 0 || n > 64 {
		return 0, false
	}
	return int(n), true
}

type cfgEdge struct {
	from, to *ssa.BasicBlock
}

type chanGoSender struct {
	goInstr *ssa.Go
	goFn    *ssa.Function
	goChan  ssa.Value // the channel value inside goFn (FreeVar load or Parameter)
}

type localChanUsage struct {
	gos     []chanGoSender
	recvOps []ssa.Instruction
	selects []chanSelectRecv
	escaped bool
}

type chanSelectRecv struct {
	sel     *ssa.Select
	caseIdx int // index in sel.States
}

func checkLocalChanLeak(c *inspect.Checker, fn *ssa.Function, mc *ssa.MakeChan, chanCap int) {
	u := inspectLocalChan(fn, mc)
	if u.escaped || len(u.gos) == 0 {
		return
	}
	// Skip when any receive or select on the channel is inside a CFG cycle
	// (e.g. a counter loop `for i := 0; i < 2; i++ { select { ... } }` where
	// the loop-exit path without receiving is infeasible).
	for _, r := range u.recvOps {
		if c.Prog.InLoop(r) {
			return
		}
	}
	for _, sr := range u.selects {
		if c.Prog.InLoop(sr.sel) {
			return
		}
	}

	type resolvedSender struct {
		chanGoSender
		sends []chanSendSite
	}
	var senders, conditional []resolvedSender
	for _, g := range u.gos {
		if inspect.UnreachableBlock(g.goInstr.Block()) {
			return
		}
		// Skip fan-out loops (`for ... { go ... }` followed by `for ... { <-ch }`)
		// where the two loops have correlated iteration counts.
		if c.Prog.InLoop(g.goInstr) {
			return
		}
		// Verify g.goChan does not escape or get received inside g.goFn, and
		// collect its blocking sends.
		sends, others, ok := findChanSends(g.goFn, g.goChan)
		if !ok {
			return
		}
		if len(sends) > 0 {
			senders = append(senders, resolvedSender{chanGoSender: g, sends: sends})
		} else if chanCap == 0 {
			conditional = append(conditional, resolvedSender{chanGoSender: g, sends: others})
		}
	}

	recvs := make(map[ssa.Instruction]bool, len(u.recvOps))
	for _, r := range u.recvOps {
		recvs[r] = true
	}
	recvEdges := make(map[cfgEdge]bool)
	var noEdgeSelects []*ssa.Select
	for _, sr := range u.selects {
		if from, to := engine.CaseEdge(sr.sel, sr.caseIdx); from != nil {
			recvEdges[cfgEdge{from, to}] = true
		} else {
			noEdgeSelects = append(noEdgeSelects, sr.sel)
		}
	}

	for _, g := range conditional {
		for _, site := range g.sends {
			if checkSend(c, fn, mc, g.chanGoSender, site, recvs, recvEdges) {
				return
			}
		}
	}
	if len(senders) == 0 {
		return
	}

	// Single-goroutine unbuffered channel: check the zero-receive path from the
	// go statement first (preserving detection even when the go is conditional
	// or performs multiple sends).
	if chanCap == 0 && len(u.gos) == 1 && len(senders) == 1 {
		g := senders[0]
		if !hasCorrelatedCondition(g.goInstr, u.recvOps, u.selects) &&
			!senderSignalsCompletionChan(fn, mc, g.goInstr, g.goFn, g.sends[0]) {
			if checkSend(c, fn, mc, g.chanGoSender, g.sends[0], recvs, recvEdges) {
				return
			}
		}
		if len(g.sends) == 1 {
			return
		}
	}

	// Skip when receives in fn are correlated with each other (e.g.
	// `if err != nil { <-ch }; if err == nil { <-ch }` or a phi flag set by
	// a select case) so an infeasible path does not undercount receives.
	if hasCorrelatedReceives(u.recvOps, u.selects) {
		return
	}

	// Skip when a counted sender signals a completion channel after its sends
	// that fn receives from (e.g. `ch <- a; ch <- b; close(done)` with
	// `select { case <-ch: ... case <-done: ... }`).
	for _, g := range senders {
		if senderSignalsCompletionChan(fn, mc, g.goInstr, g.goFn, g.sends[len(g.sends)-1]) {
			return
		}
	}

	// Multi-goroutine or buffered channel: count guaranteed sends from go
	// statements that dominate a Return, and check whether fn can reach that
	// Return with fewer than (totalSends - chanCap) receives.
	for _, sel := range noEdgeSelects {
		// Conservative fallback if the select case branch could not be matched.
		recvs[sel] = true
	}

	// The returns with a leak of the same goroutines after the same number of receives.
	var rets []*ssa.Return
	var leaking []resolvedSender
	sends, received := 0, 0
	for _, b := range fn.Blocks {
		if inspect.UnreachableBlock(b) {
			continue
		}
		for _, instr := range b.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok || c.Outcomes().NeedsImpossibleError(ret) {
				continue
			}
			totalSends := 0
			var domSenders []resolvedSender
			correlated := false
			for _, g := range senders {
				if !engine.Dominates(g.goInstr, ret) {
					continue
				}
				if hasCorrelatedCondition(g.goInstr, u.recvOps, u.selects) {
					correlated = true
					break
				}
				totalSends += len(g.sends)
				domSenders = append(domSenders, g)
			}
			if correlated || totalSends <= chanCap || len(domSenders) == 0 {
				continue
			}
			need := totalSends - chanCap
			gotRecvs, leaked := reachesWithFewerReceives(mc, ret, need, recvs, recvEdges)
			if !leaked {
				continue
			}
			if len(rets) == 0 {
				leaking, sends, received = domSenders, totalSends, gotRecvs
			}
			if gotRecvs == received && slices.EqualFunc(domSenders, leaking, func(a, b resolvedSender) bool { return a.goInstr == b.goInstr }) {
				rets = append(rets, ret)
			}
		}
	}
	if len(rets) == 0 {
		return
	}
	last := leaking[len(leaking)-1]
	send := last.sends[0].send
	if len(leaking) == 1 {
		send = last.sends[min(chanCap+received, len(last.sends)-1)].send
	}
	// A path without a receive is simpler to prove than one with too few of them.
	reached, step := c.Outcomes().WayToReturn(last.goInstr, rets, func(instr ssa.Instruction) bool { return recvs[instr] },
		func(from, to *ssa.BasicBlock) bool { return recvEdges[cfgEdge{from, to}] })
	isUnclear := len(reached) == 0
	if isUnclear {
		reached = rets[:1]
	}
	f := emitSendLeak(c, fn, mc, last.goInstr, send, reached, chanCap, len(leaking), sends, received)
	if isUnclear && f != nil {
		f.Assume("The function can return before it receives all the values.")
	}
	// The count has the sends of all these goroutines, so none of them can end early.
	var waits []ssa.Instruction
	for _, g := range leaking {
		for _, site := range g.sends {
			waits = append(waits, site.send, site.wait())
		}
	}
	doubtReturn(c, f, step, waits...)
}

func emitSendLeak(c *inspect.Checker, fn *ssa.Function, mc *ssa.MakeChan, goInstr *ssa.Go, send *ssa.Send, rets []*ssa.Return, chanCap, numSenders, totalSends, gotRecvs int) *claim.Finding {
	chanDesc := fmt.Sprintf("channel (cap %d)", chanCap)
	if chanCap == 0 {
		chanDesc = "unbuffered channel"
	}
	evidence := []report.Evidence{
		{Pos: mc.Pos(), Label: chanDesc + " created here"},
		{Pos: goInstr.Pos(), Label: "goroutine started here"},
		{Pos: send.Pos(), Label: "goroutine blocks sending on " + chanDesc + " here", Kind: report.StepConflict},
	}
	simple := chanCap == 0 && numSenders == 1 && totalSends == 1 && gotRecvs == 0
	how := "without receiving"
	if !simple {
		how = fmt.Sprintf("after %d receive(s) (%d send(s) require at least %d)", gotRecvs, totalSends, totalSends-chanCap)
	}
	where, returns := showReturns(c, rets, how)
	evidence = append(evidence, returns...)
	title := "goroutine leaks on channel send"
	subject := fmt.Sprintf("goroutine started at %s", c.At(goInstr.Pos()))
	if numSenders > 1 {
		subject = fmt.Sprintf("one of %d sender goroutines (e.g. started at %s)", numSenders, c.At(goInstr.Pos()))
	}
	msg := fmt.Sprintf("%s blocks forever sending on %s created at %s: %d unconditional send(s) exceed capacity plus %d receive(s) when caller returns%s; increase the buffer size or select on context cancellation",
		subject, chanDesc, c.At(mc.Pos()), totalSends, gotRecvs, where)
	if simple {
		title = "goroutine leaks on unbuffered channel send"
		msg = fmt.Sprintf("goroutine started at %s blocks forever sending on unbuffered channel created at %s if caller returns%s without receiving; buffer the channel or select on context cancellation",
			c.At(goInstr.Pos()), c.At(mc.Pos()), where)
	}
	return c.Emit(fn, report.RuleGoroutineLeak, send.Pos(), "goroutine-leak", title, msg, evidence)
}

// showReturns returns the text and the evidence for rets: the caller returns at one of them. how tells about the receives or sends before it. where
// is empty if a statement has no position.
func showReturns(c *inspect.Checker, rets []*ssa.Return, how string) (where string, evidence []report.Evidence) {
	label := "caller can return here " + how
	if len(rets) > 1 {
		label += ", or at a different return"
	}
	var places []string
	for _, ret := range rets {
		if pos := ret.Pos(); pos.IsValid() {
			places = append(places, c.At(pos))
			evidence = append(evidence, report.Evidence{Pos: pos, Label: label, Kind: report.StepConflict})
		}
	}
	if len(places) == len(rets) {
		where = " at " + strings.Join(places, " or ")
	}
	return where, evidence
}

// checkSend reports a send of the goroutine of g on the unbuffered channel mc, if fn can return without a receive. It is sufficient that
// one run of the goroutine makes the send:
//
//	go func() {
//		v, err := load()
//		if err != nil {
//			return
//		}
//		ch <- v
//	}()
func checkSend(c *inspect.Checker, fn *ssa.Function, mc *ssa.MakeChan, g chanGoSender, site chanSendSite, recvs map[ssa.Instruction]bool, recvEdges map[cfgEdge]bool) bool {
	left := leavesWaiting(c, fn, g.goInstr, site.wait(),
		func(instr ssa.Instruction) bool { return recvs[instr] },
		func(from, to *ssa.BasicBlock) bool { return recvEdges[cfgEdge{from, to}] })
	if left == nil {
		return false
	}
	left.addDoubts(c, emitSendLeak(c, fn, mc, g.goInstr, site.send, left.rets, 0, 1, 1, 0))
	return true
}

// departure is a way of a function from start to one of the return statements rets, on which it leaves the goroutine of start at the instruction
// wait. The way has no instruction for which stop is true, and no step for which blocked is true.
type departure struct {
	start   *ssa.Go
	wait    ssa.Instruction
	rets    []*ssa.Return
	step    *outcome.Open // the step that possibly no run takes, or nil
	stop    func(ssa.Instruction) bool
	blocked func(from, to *ssa.BasicBlock) bool
	open    []*outcome.Open // the steps of the way that the goroutine possibly excludes if it gets to wait
}

// leavesWaiting looks for a departure of fn. stop and blocked tell what ends the wait. The result is nil if there is none.
func leavesWaiting(c *inspect.Checker, fn *ssa.Function, start *ssa.Go, wait ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) *departure {
	if needsCaller(fn, start, wait) || !c.Outcomes().Runs(start) || !c.Outcomes().Runs(wait) {
		return nil
	}
	w := waitingFor(c, start, wait)
	d := &departure{start: start, wait: wait, rets: returnsOf(fn), stop: func(instr ssa.Instruction) bool { return w.signals[instr] || stop(instr) }}
	isExcluded := func(from, to *ssa.BasicBlock) bool { return blocked(from, to) || w.excludes(from, to) }
	mayBeExcluded := func(from, to *ssa.BasicBlock) bool { return blocked(from, to) || w.mayExclude(from, to) }
	find := func(blocked func(from, to *ssa.BasicBlock) bool) bool {
		rets, step := c.Outcomes().WayToReturn(start, d.rets, d.stop, blocked)
		if len(rets) > 0 {
			d.rets, d.step, d.blocked = rets, step, blocked
		}
		return len(rets) > 0
	}
	if find(mayBeExcluded) {
		return d
	}
	if len(w.conditions) == 0 || !find(isExcluded) {
		return nil
	}
	// Block each open step without which a way to the same return stays. The other ones are then on each way that stays.
	for _, from := range fn.Blocks {
		for _, to := range from.Succs {
			if isExcluded(from, to) || !mayBeExcluded(from, to) {
				continue
			}
			before := d.blocked
			without := func(a, b *ssa.BasicBlock) bool { return a == from && b == to || before(a, b) }
			if find(without) {
				continue
			}
			branch, holds := branchOf(from, to)
			d.open = append(d.open, &outcome.Open{Branch: branch, Holds: holds})
		}
	}
	return d
}

func returnsOf(fn *ssa.Function) (rets []*ssa.Return) {
	for _, b := range fn.Blocks {
		if ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			rets = append(rets, ret)
		}
	}
	return rets
}

// waiting is what the function that starts a goroutine can know while the goroutine waits.
type waiting struct {
	c           *inspect.Checker
	conditions  []condition
	signals     map[ssa.Instruction]bool // the receives that do not end, see signalsWithout
	signalEdges map[cfgEdge]bool
}

// waitingFor returns the knowledge about the goroutine of start while it is at the first of waits. Each of the others is the call of the
// function that has the one before it, and the last one is in the function that start runs.
func waitingFor(c *inspect.Checker, start *ssa.Go, waits ...ssa.Instruction) waiting {
	last := len(waits) - 1
	w := waiting{c: c, conditions: conditionsBefore(start, waits[last])}
	for i, wait := range waits[:last] {
		w.conditions = append(w.conditions, conditionsBefore(waits[i+1].(ssa.CallInstruction), wait)...)
	}
	w.signals, w.signalEdges = signalsWithout(start.Parent(), start, waits[last])
	return w
}

// excludes reports whether the goroutine surely does not wait if its starter takes the step.
func (w waiting) excludes(from, to *ssa.BasicBlock) bool {
	branch, holds := branchOf(from, to)
	return w.signalEdges[cfgEdge{from, to}] || branch != nil && slices.ContainsFunc(w.conditions, func(cond condition) bool {
		step := conditionOf(branch.Cond, holds)
		return cond.holds != step.holds && isSameValue(cond.value, step.value)
	})
}

// mayExclude reports whether the goroutine possibly does not wait if its starter takes the step.
func (w waiting) mayExclude(from, to *ssa.BasicBlock) bool {
	branch, holds := branchOf(from, to)
	return w.excludes(from, to) || branch != nil && slices.ContainsFunc(w.conditions, func(cond condition) bool {
		return w.c.Outcomes().MayExclude(cond.value, cond.holds, branch.Cond, holds)
	})
}

// addDoubts adds the assumptions of f, a finding about the departure. f can be nil.
func (d *departure) addDoubts(c *inspect.Checker, f *claim.Finding) {
	if f == nil {
		return
	}
	doubtReturn(c, f, d.step, d.wait)
	doubts, _ := c.Outcomes().Together(d.wait) // leavesWaiting examined that a run gets to wait
	for _, open := range d.open {
		doubts = append(doubts, outcome.Doubt(c.Pass.Fset, open))
	}
	for _, doubt := range doubts {
		f.Assume(doubt)
	}
}

// needsCaller reports whether the goroutine of start gets to wait only after a receive from a channel that fn makes, and possibly ends without
// it. The function can then know that the goroutine does not wait:
//
//	go func() {
//		for job := range jobs {
//			results <- run(job)
//		}
//	}()
//	if len(list) == 0 {
//		close(jobs)
//		return nil
//	}
func needsCaller(fn *ssa.Function, start *ssa.Go, wait ssa.Instruction) bool {
	canEnd, receives := false, false
	isFromCaller := func(ch ssa.Value) bool { return resolveLocalMakeChan(fn, start, ch) != nil }
	engine.AnyInstr(wait.Parent(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Return:
			canEnd = canEnd || !engine.Dominates(wait, x)
		case *ssa.UnOp:
			receives = receives || x.Op == token.ARROW && x != wait && engine.Dominates(x, wait) && isFromCaller(x.X)
		case *ssa.Select:
			for i, state := range x.States {
				_, to := engine.CaseEdge(x, i)
				receives = receives || state.Dir == types.RecvOnly && to != nil && len(to.Preds) == 1 && to.Dominates(wait.Block()) && isFromCaller(state.Chan)
			}
		}
		return false
	})
	return canEnd && receives
}

// condition is a value that has the result holds in a run.
type condition struct {
	value ssa.Value
	holds bool
}

// conditionOf returns the condition for the result holds of v. A negation, or a comparison of a bool with a constant, such as ok == false, gives the
// condition of the bool.
func conditionOf(v ssa.Value, holds bool) condition {
	for {
		v, holds = engine.PeelNot(v, holds)
		test, ok := v.(*ssa.BinOp)
		if !ok || test.Op != token.EQL && test.Op != token.NEQ {
			return condition{v, holds}
		}
		value := test.X
		k, ok := inspect.BoolConstVal(test.Y)
		if !ok {
			value = test.Y
			if k, ok = inspect.BoolConstVal(test.X); !ok {
				return condition{v, holds}
			}
		}
		v, holds = value, holds == ((test.Op == token.EQL) == k)
	}
}

// conditionsBefore returns the conditions that lead to wait in the function that start calls. If a condition reads a parameter, the result also has
// the condition with the argument, because the function that has the call can examine it too.
func conditionsBefore(start ssa.CallInstruction, wait ssa.Instruction) (conditions []condition) {
	argument := func(v ssa.Value) ssa.Value {
		param, ok := v.(*ssa.Parameter)
		if i := slices.Index(wait.Parent().Params, param); ok && i >= 0 && i < len(start.Common().Args) {
			return start.Common().Args[i]
		}
		return v
	}
	engine.Conditions(wait, func(branch *ssa.If, holds bool) {
		cond := conditionOf(branch.Cond, holds)
		conditions = append(conditions, cond)
		given := argument(cond.value)
		if compared, ok := cond.value.(*ssa.BinOp); ok {
			if x, y := argument(compared.X), argument(compared.Y); x != compared.X || y != compared.Y {
				test := *compared
				test.X, test.Y = x, y
				given = &test
			}
		}
		if given != cond.value {
			conditions = append(conditions, conditionOf(given, cond.holds))
		}
	})
	return conditions
}

// branchOf returns the if statement at the end of from, and its result for the step to the block to. branch is nil if there is no condition.
func branchOf(from, to *ssa.BasicBlock) (branch *ssa.If, holds bool) {
	branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
	if !ok || from.Succs[0] == from.Succs[1] {
		return nil, false
	}
	return branch, to == from.Succs[0]
}

// isSameValue reports whether the conditions a and b surely have the same value: they read one value that does not change, or compare it with
// one constant.
func isSameValue(a, b ssa.Value) bool {
	x, ok := a.(*ssa.BinOp)
	y, ok2 := b.(*ssa.BinOp)
	if !ok || !ok2 {
		return engine.Origin(a) == engine.Origin(b)
	}
	return x.Op == y.Op && engine.Origin(x.X) == engine.Origin(y.X) && sameCondExpr(true, x.Y, y.Y, 0)
}

// signalsWithout returns the receives of fn from the channels that only the goroutine of start uses, and only if it does not get to wait. While
// the goroutine waits, these receives do not end:
//
//	go func() {
//		v, err := load()
//		if err != nil {
//			errs <- err
//			return
//		}
//		ch <- v
//	}()
func signalsWithout(fn *ssa.Function, start *ssa.Go, wait ssa.Instruction) (recvs map[ssa.Instruction]bool, edges map[cfgEdge]bool) {
	recvs, edges = make(map[ssa.Instruction]bool), make(map[cfgEdge]bool)
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		ch, ok := instr.(*ssa.MakeChan)
		if !ok {
			return false
		}
		u := inspectLocalChan(fn, ch)
		if u.escaped || len(u.gos) != 1 || u.gos[0].goInstr != start || usedBefore(u.gos[0].goChan, wait) {
			return false
		}
		for _, r := range u.recvOps {
			recvs[r] = true
		}
		for _, sr := range u.selects {
			if from, to := engine.CaseEdge(sr.sel, sr.caseIdx); from != nil {
				edges[cfgEdge{from, to}] = true
			}
		}
		return false
	})
	return recvs, edges
}

// usedBefore reports whether the function of wait possibly signals the channel ch, its parameter or a captured variable, before wait, or gives
// the channel to other code.
func usedBefore(ch ssa.Value, wait ssa.Instruction) bool {
	return slices.ContainsFunc(*ch.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.UnOp:
			return usedBefore(x, wait)
		case *ssa.Defer:
			return !inspect.IsBuiltin(&x.Call, "close")
		case *ssa.Send, *ssa.Call, *ssa.Select:
			return engine.MayPrecede(ref, wait, nil)
		}
		return true
	})
}

// doubtReturn adds an assumption to f if step, a step to the return, is not nil, or if a goroutine possibly ends before one of waits. f can be
// nil.
func doubtReturn(c *inspect.Checker, f *claim.Finding, step *outcome.Open, waits ...ssa.Instruction) {
	if f == nil {
		return
	}
	if step != nil {
		f.Assume(outcome.Doubt(c.Pass.Fset, step))
	}
	if slices.ContainsFunc(waits, func(wait ssa.Instruction) bool { return mayEndBefore(c, wait) }) {
		f.Assume(doubtEnd)
	}
}

const doubtEnd = "The goroutine does not end with runtime.Goexit, or with a panic that it recovers, before it waits."

// goexits has the functions that end only their goroutine.
var goexits = engine.NewFuncSet(map[string]string{
	"runtime":           "Goexit",
	"(*testing.common)": "FailNow Fatal Fatalf Skip SkipNow Skipf",
})

// mayEndBefore reports whether a run of the goroutine possibly ends before wait, and the program continues: the function has no return
// statement on this way. The caller can know the condition:
//
//	go func() {
//		if !ok {
//			runtime.Goexit()
//		}
//		out <- 1
//	}()
//	if !ok {
//		return 0
//	}
func mayEndBefore(c *inspect.Checker, wait ssa.Instruction) bool {
	return mayEnd(c, wait, false)
}

// mayEnd is mayEndBefore. If worked is true, the goroutine waits in a loop, and it got a value before. Then the work for this value can also
// end it, because each value can cause a panic.
func mayEnd(c *inspect.Checker, wait ssa.Instruction, worked bool) bool {
	fn := wait.Parent()
	ends := worked || c.Outcomes().CanStop(fn.Blocks[0].Instrs[0], wait)
	exits, recovers := false, false
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Call:
			exits = exits || goexits.HasFunc(engine.CalleeOf(&x.Call)) && (worked || !engine.Dominates(wait, x))
		case *ssa.Panic:
			ends = ends || !engine.Dominates(wait, x)
		case *ssa.Defer:
			callee := engine.FuncValue(x.Call.Value)
			recovers = recovers || callee != nil && engine.AnyInstr(callee, func(instr ssa.Instruction) bool {
				call, ok := instr.(*ssa.Call)
				return ok && inspect.IsBuiltin(&call.Call, "recover")
			})
		}
		return false
	})
	return exits || recovers && ends
}

// reachesWithFewerReceives reports whether there is a CFG path from mc to ret
// that executes strictly fewer than need receives from mc, returning the
// receive count observed along the first leaking path found.
func reachesWithFewerReceives(
	mc *ssa.MakeChan,
	ret *ssa.Return,
	need int,
	stopRecv map[ssa.Instruction]bool,
	recvEdges map[cfgEdge]bool,
) (int, bool) {
	received := 0
	found := outcome.Walk(nil, outcome.Way{Start: outcome.After(mc)}, 0, outcome.Steps[int]{
		Visit: func(instr ssa.Instruction, recvs int) (int, outcome.Verdict) {
			if instr == ret {
				received = recvs
				return recvs, outcome.Occurs
			}
			if stopRecv[instr] {
				if recvs++; recvs >= need {
					return recvs, outcome.Prevented
				}
			}
			return recvs, outcome.Continues
		},
		Step: func(from, to *ssa.BasicBlock, recvs int) (int, bool) {
			if recvEdges[cfgEdge{from: from, to: to}] {
				recvs++
			}
			return recvs, recvs < need
		},
	})
	return received, found != nil
}

// inspectLocalChan verifies that mc is used only inside fn and spawned local
// goroutines (either captured via MakeClosure or passed directly as a
// parameter to a go literal/local function).
func inspectLocalChan(fn *ssa.Function, mc *ssa.MakeChan) localChanUsage {
	var u localChanUsage
	seen := make(map[ssa.Value]bool)
	var visit func(v ssa.Value)
	visit = func(v ssa.Value) {
		if seen[v] || u.escaped {
			return
		}
		seen[v] = true
		refs := v.Referrers()
		if refs == nil {
			return
		}
		for _, r := range *refs {
			if u.escaped {
				return
			}
			switch x := r.(type) {
			case *ssa.DebugRef:
			case *ssa.ChangeType:
				if x.X == v {
					visit(x)
				} else {
					u.escaped = true
				}
			case *ssa.Store:
				// Allow storing mc into a single unmutated local Alloc cell
				// (created when a closure captures ch).
				if x.Val == v && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && inspect.SoleAllocStore(fn, alloc) == x {
						visitCell(fn, alloc, &u, visit)
						continue
					}
				}
				u.escaped = true
			case *ssa.UnOp:
				if x.Op == token.ARROW && x.X == v && x.Parent() == fn {
					u.recvOps = append(u.recvOps, x)
					continue
				}
				u.escaped = true
			case *ssa.Select:
				if x.Parent() != fn {
					u.escaped = true
					continue
				}
				foundRecv := false
				for idx, st := range x.States {
					if st.Chan == v {
						if st.Dir == types.RecvOnly {
							u.selects = append(u.selects, chanSelectRecv{sel: x, caseIdx: idx})
							foundRecv = true
						} else {
							// Caller sending on ch: unexpected, stay conservative.
							u.escaped = true
						}
					}
				}
				if !foundRecv {
					u.escaped = true
				}
			case *ssa.Go:
				if x.Parent() != fn || x.Call.IsInvoke() {
					u.escaped = true
					continue
				}
				callee := x.Call.StaticCallee()
				if callee == nil || len(callee.Blocks) == 0 || callee.Pkg != fn.Pkg {
					u.escaped = true
					continue
				}
				argIdx := soleIndex(x.Call.Args, v)
				if argIdx < 0 || argIdx >= len(callee.Params) {
					u.escaped = true
					continue
				}
				u.gos = append(u.gos, chanGoSender{goInstr: x, goFn: callee, goChan: callee.Params[argIdx]})
			default:
				u.escaped = true
			}
		}
	}
	visit(mc)
	return u
}

func visitCell(fn *ssa.Function, alloc *ssa.Alloc, u *localChanUsage, visitVal func(ssa.Value)) {
	refs := alloc.Referrers()
	if refs == nil {
		return
	}
	for _, r := range *refs {
		if u.escaped {
			return
		}
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Store:
			if x.Addr != alloc {
				u.escaped = true
			}
		case *ssa.UnOp:
			if x.Op == token.MUL && x.X == alloc && x.Parent() == fn {
				visitVal(x)
				continue
			}
			u.escaped = true
		case *ssa.MakeClosure:
			// Must be used exclusively as the target of a single *ssa.Go in fn.
			clFn, ok := x.Fn.(*ssa.Function)
			if !ok || len(clFn.Blocks) == 0 || x.Parent() != fn {
				u.escaped = true
				continue
			}
			goInstr, ok := inspect.SoleCallOf(x).(*ssa.Go)
			if !ok || goInstr.Parent() != fn {
				u.escaped = true
				continue
			}
			fvIdx := soleIndex(x.Bindings, alloc)
			if fvIdx < 0 || fvIdx >= len(clFn.FreeVars) {
				u.escaped = true
				continue
			}
			u.gos = append(u.gos, chanGoSender{goInstr: goInstr, goFn: clFn, goChan: clFn.FreeVars[fvIdx]})
		default:
			u.escaped = true
		}
	}
}

// soleIndex returns the index of v in values if it appears once, or -1.
func soleIndex(values []ssa.Value, v ssa.Value) int {
	i := slices.Index(values, v)
	if i < 0 || slices.Contains(values[i+1:], v) {
		return -1
	}
	return i
}

type chanSendSite struct {
	send       *ssa.Send
	deferInstr *ssa.Defer // nil for direct sends in goFn
}

// wait returns the instruction of goFn that makes the send: the send, or the defer statement that causes it.
func (s chanSendSite) wait() ssa.Instruction {
	if s.deferInstr != nil {
		return s.deferInstr
	}
	return s.send
}

// findChanSends verifies that ch does not escape or get received
// inside goFn (permitting only Send, FreeVar loads, ChangeType, close, and
// DebugRef) and returns all blocking *ssa.Send instructions on ch that
// dominate every normal *ssa.Return of goFn, and the others.
func findChanSends(goFn *ssa.Function, ch ssa.Value) (always, others []chanSendSite, ok bool) {
	return findChanSendsDepth(goFn, ch, 0)
}

func isExitDefer(d *ssa.Defer) bool {
	if callee := d.Call.StaticCallee(); callee != nil && callee.Pkg != nil && callee.Pkg.Pkg != nil {
		switch callee.Pkg.Pkg.Path() {
		case "os", "syscall":
			return callee.Name() == "Exit"
		case "log":
			return strings.HasPrefix(callee.Name(), "Fatal")
		}
	}
	return false
}

func findChanSendsDepth(goFn *ssa.Function, ch ssa.Value, depth int) (always, others []chanSendSite, ok bool) {
	// Collect all SSA values inside goFn representing ch (either ch directly if
	// it is a Parameter, or loads *fv if ch is a *ssa.FreeVar, plus ChangeType),
	// rejecting any escape, nested capture, receive, or call.
	type deferredSend struct {
		def   *ssa.Defer
		sends []chanSendSite
	}
	var deferSends []deferredSend
	var deferStops []*ssa.Defer
	seenDefer := make(map[*ssa.Defer]bool)
	addDeferred := func(d *ssa.Defer, fn *ssa.Function, v ssa.Value) bool {
		sub, _, ok := findChanSendsDepth(fn, v, depth+1)
		if !ok {
			return false
		}
		if len(sub) > 0 && !seenDefer[d] {
			seenDefer[d] = true
			for i := range sub {
				sub[i].deferInstr = d
			}
			deferSends = append(deferSends, deferredSend{def: d, sends: sub})
		}
		return true
	}
	chVals := map[ssa.Value]bool{}
	seen := map[ssa.Value]bool{ch: true}
	queue := []ssa.Value{ch}
	if _, isFV := ch.(*ssa.FreeVar); !isFV {
		chVals[ch] = true
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		refs := cur.Referrers()
		if refs == nil {
			continue
		}
		for _, r := range *refs {
			switch x := r.(type) {
			case *ssa.DebugRef:
			case *ssa.Send:
				if x.Chan != cur || x.Parent() != goFn {
					return nil, nil, false
				}
			case *ssa.UnOp:
				if x.Op == token.MUL && x.X == cur && x.Parent() == goFn {
					if !seen[x] {
						seen[x] = true
						chVals[x] = true
						queue = append(queue, x)
					}
					continue
				}
				return nil, nil, false
			case *ssa.ChangeType:
				if x.X == cur && x.Parent() == goFn {
					if !seen[x] {
						seen[x] = true
						chVals[x] = true
						queue = append(queue, x)
					}
					continue
				}
				return nil, nil, false
			case *ssa.Call:
				// Permit close(ch) after send, but reject any other call.
				if inspect.IsBuiltin(&x.Call, "close") && x.Call.Args[0] == cur && x.Parent() == goFn {
					continue
				}
				return nil, nil, false
			case *ssa.Defer:
				// Permit defer close(ch).
				if inspect.IsBuiltin(&x.Call, "close") && x.Call.Args[0] == cur && x.Parent() == goFn {
					deferStops = append(deferStops, x)
					continue
				}
				// Permit defer sendHelper(ch, ...) for a same-package helper.
				if depth == 0 && x.Parent() == goFn && !x.Call.IsInvoke() {
					if callee := x.Call.StaticCallee(); callee != nil && callee != goFn && callee.Pkg == goFn.Pkg && len(callee.Blocks) > 0 {
						if i := soleIndex(x.Call.Args, cur); i >= 0 && i < len(callee.Params) && addDeferred(x, callee, callee.Params[i]) {
							continue
						}
					}
				}
				return nil, nil, false
			case *ssa.MakeClosure:
				// Permit a deferred closure `defer func() { ch <- v }()` inside goFn.
				if depth == 0 && x.Parent() == goFn {
					if d, ok := inspect.SoleCallOf(x).(*ssa.Defer); ok && d.Parent() == goFn {
						if lit, ok := x.Fn.(*ssa.Function); ok && len(lit.Blocks) > 0 {
							if i := soleIndex(x.Bindings, cur); i >= 0 && i < len(lit.FreeVars) && addDeferred(d, lit, lit.FreeVars[i]) {
								continue
							}
						}
					}
				}
				return nil, nil, false
			default:
				// Reject Go, Store, Select, UnOp(ARROW), Return, etc.
				return nil, nil, false
			}
		}
	}

	var sends []*ssa.Send
	var rets []*ssa.Return
	for _, b := range goFn.Blocks {
		if inspect.UnreachableBlock(b) {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Send:
				if chVals[x.Chan] {
					sends = append(sends, x)
				}
			case *ssa.Defer:
				if isExitDefer(x) {
					deferStops = append(deferStops, x)
				}
			case *ssa.Return:
				rets = append(rets, x)
			}
		}
	}
	if (len(sends) == 0 && len(deferSends) == 0) || len(rets) == 0 {
		return nil, nil, true
	}
	var directSends []*ssa.Send
	for _, s := range sends {
		ok := true
		for _, ret := range rets {
			if !engine.Dominates(s, ret) {
				ok = false
				break
			}
		}
		if ok {
			directSends = append(directSends, s)
		} else {
			others = append(others, chanSendSite{send: s})
		}
	}
	slices.SortFunc(directSends, func(a, b *ssa.Send) int {
		if engine.Dominates(a, b) {
			return -1
		}
		if engine.Dominates(b, a) {
			return 1
		}
		return 0
	})
	domSends := make([]chanSendSite, 0, len(directSends)+len(deferSends))
	for _, s := range directSends {
		domSends = append(domSends, chanSendSite{send: s})
	}
	// Order deferred sends in LIFO execution order (reverse registration dominance)
	// and skip any deferred send preceded in execution by a later defer close(ch)
	// or defer os.Exit/log.Fatal (which panics or exits before the send runs).
	slices.SortFunc(deferSends, func(a, b deferredSend) int {
		if engine.Dominates(b.def, a.def) {
			return -1 // a registered after b => a executes before b
		}
		if engine.Dominates(a.def, b.def) {
			return 1
		}
		return 0
	})
	for _, ds := range deferSends {
		if inspect.UnreachableBlock(ds.def.Block()) || inspect.Repeats(ds.def) {
			continue
		}
		ok := true
		for _, ret := range rets {
			if !engine.Dominates(ds.def, ret) {
				ok = false
				break
			}
		}
		if slices.ContainsFunc(deferStops, func(d *ssa.Defer) bool {
			return !inspect.UnreachableBlock(d.Block()) && engine.Dominates(ds.def, d)
		}) {
			continue
		}
		if !ok {
			others = append(others, ds.sends...)
			continue
		}
		domSends = append(domSends, ds.sends...)
	}
	return domSends, others, true
}

// hasCorrelatedReceives reports whether two receives/selects in fn are guarded
// by distinct branches on the same or complementary condition, or whether a
// receive is guarded by a phi condition (e.g. a flag set by another receive).
func hasCorrelatedReceives(recvOps []ssa.Instruction, selects []chanSelectRecv) bool {
	type condEntry struct {
		branch *ssa.If
		cond   ssa.Value
		taken  bool
	}
	all := make([]ssa.Instruction, 0, len(recvOps)+len(selects))
	all = append(all, recvOps...)
	for _, sr := range selects {
		all = append(all, sr.sel)
	}
	if len(all) < 2 {
		return false
	}
	condsByRecv := make([][]condEntry, len(all))
	for i, instr := range all {
		var entries []condEntry
		phiGuarded := false
		engine.Conditions(instr, func(branch *ssa.If, taken bool) {
			if _, isPhi := branch.Cond.(*ssa.Phi); isPhi {
				phiGuarded = true
			}
			if un, ok := branch.Cond.(*ssa.UnOp); ok && un.Op == token.NOT {
				if _, isPhi := un.X.(*ssa.Phi); isPhi {
					phiGuarded = true
				}
			}
			entries = append(entries, condEntry{branch: branch, cond: branch.Cond, taken: taken})
		})
		if phiGuarded {
			return true
		}
		condsByRecv[i] = entries
	}
	for i := range condsByRecv {
		for j := i + 1; j < len(condsByRecv); j++ {
			for _, ci := range condsByRecv[i] {
				for _, cj := range condsByRecv[j] {
					if ci.branch == cj.branch {
						continue
					}
					if sameCondExpr(false, ci.cond, cj.cond, 0) || negatedCondExpr(ci.cond, cj.cond) {
						return true
					}
				}
			}
		}
	}
	return false
}

func negatedCondExpr(a, b ssa.Value) bool {
	if ua, ok := a.(*ssa.UnOp); ok && ua.Op == token.NOT && sameCondExpr(false, ua.X, b, 0) {
		return true
	}
	if ub, ok := b.(*ssa.UnOp); ok && ub.Op == token.NOT && sameCondExpr(false, a, ub.X, 0) {
		return true
	}
	ba, ok1 := a.(*ssa.BinOp)
	bb, ok2 := b.(*ssa.BinOp)
	if !ok1 || !ok2 {
		return false
	}
	if bb.Op != inspect.Negated(ba.Op) {
		return false
	}
	if sameCondExpr(false, ba.X, bb.X, 0) && sameCondExpr(false, ba.Y, bb.Y, 0) {
		return true
	}
	return (ba.Op == token.EQL || ba.Op == token.NEQ) &&
		sameCondExpr(false, ba.X, bb.Y, 0) && sameCondExpr(false, ba.Y, bb.X, 0)
}

// chanOrigin returns the canonical SSA value for a channel. It uses
// engine.Origin first, and if that stops at a load of an escaped local
// variable (e.g. after &done), it unwraps captured variables to the
// underlying Alloc so loads of the same variable match.
func chanOrigin(v ssa.Value) ssa.Value {
	v = engine.Origin(v)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if addr, ok := engine.Variable(load.X); ok {
			if _, ok := addr.(*ssa.Alloc); ok {
				return addr
			}
		}
	}
	return v
}

// senderSignalsCompletionChan reports whether goFn closes or sends on another
// channel created in fn (distinct from dataChan) after lastSend, and fn
// receives from that channel.
func senderSignalsCompletionChan(fn *ssa.Function, dataChan *ssa.MakeChan, goInstr *ssa.Go, goFn *ssa.Function, lastSend chanSendSite) bool {
	signals := func(ch ssa.Value) bool {
		ch = chanOrigin(ch)
		if p, ok := ch.(*ssa.Parameter); ok {
			if i := slices.Index(goFn.Params, p); i >= 0 && i < len(goInstr.Call.Args) {
				ch = chanOrigin(goInstr.Call.Args[i])
			}
		}
		return ch != dataChan && fnReceivesFrom(fn, ch)
	}
	if engine.AnyInstr(lastSend.send.Parent(), func(instr ssa.Instruction) bool {
		if inspect.UnreachableBlock(instr.Block()) || !engine.Dominates(lastSend.send, instr) {
			return false
		}
		switch x := instr.(type) {
		case *ssa.Send:
			return signals(x.Chan)
		case *ssa.Call:
			return inspect.IsBuiltin(&x.Call, "close") && signals(x.Call.Args[0])
		}
		return false
	}) {
		return true
	}
	return engine.AnyInstr(goFn, func(instr ssa.Instruction) bool {
		x, ok := instr.(*ssa.Defer)
		if !ok || inspect.UnreachableBlock(x.Block()) || !inspect.IsBuiltin(&x.Call, "close") {
			return false
		}
		// If lastSend is deferred, defer close(done) only runs AFTER
		// lastSend under LIFO when registered BEFORE lastSend.deferInstr.
		return (lastSend.deferInstr == nil || engine.Dominates(x, lastSend.deferInstr)) && signals(x.Call.Args[0])
	})
}

func fnReceivesFrom(fn *ssa.Function, ch ssa.Value) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.UnOp:
			return x.Op == token.ARROW && chanOrigin(x.X) == ch
		case *ssa.Select:
			return slices.ContainsFunc(x.States, func(st *ssa.SelectState) bool {
				return st.Dir == types.RecvOnly && chanOrigin(st.Chan) == ch
			})
		}
		return false
	})
}

// hasCorrelatedCondition reports whether goInstr and any receive/select on the
// channel are controlled by two distinct *ssa.If branches testing the same
// condition with the same polarity (e.g. `if async { go ... }; if async { <-ch }`).
// Ignoring identical *ssa.If instructions ensures an ordinary dominating early
// guard (`if err != nil { return }`) does not hide a real leak.
func hasCorrelatedCondition(goInstr *ssa.Go, recvOps []ssa.Instruction, selects []chanSelectRecv) bool {
	type condEntry struct {
		branch *ssa.If
		cond   ssa.Value
		taken  bool
	}
	var goConds []condEntry
	engine.Conditions(goInstr, func(branch *ssa.If, taken bool) {
		goConds = append(goConds, condEntry{branch: branch, cond: branch.Cond, taken: taken})
	})
	if len(goConds) == 0 {
		return false
	}
	matches := func(instr ssa.Instruction) bool {
		hit := false
		engine.Conditions(instr, func(branch *ssa.If, taken bool) {
			if hit {
				return
			}
			for _, gc := range goConds {
				if gc.branch != branch && gc.taken == taken && sameCondExpr(false, gc.cond, branch.Cond, 0) {
					hit = true
					return
				}
			}
		})
		return hit
	}
	for _, r := range recvOps {
		if matches(r) {
			return true
		}
	}
	for _, sr := range selects {
		if matches(sr.sel) {
			return true
		}
	}
	return false
}

// isStableLenType reports whether len/cap of a value of type t cannot change
// without replacing the SSA value itself (slices, arrays, and strings; not
// maps or channels).
func isStableLenType(t types.Type) bool {
	if t == nil {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Slice, *types.Array:
		return true
	case *types.Basic:
		return u.Info()&types.IsString != 0
	}
	return false
}

// isImmutableAllocForLoads reports whether alloc has a single store dominating
// both loads and no other referrer that can write to or escape alloc.
func isImmutableAllocForLoads(alloc *ssa.Alloc, a, b ssa.Instruction) bool {
	soleStore, ok := engine.LocalStore(alloc)
	return ok && engine.Dominates(soleStore, a) && engine.Dominates(soleStore, b)
}

// sameCondExpr reports whether two SSA values represent the same condition
// expression structurally. When stable is true, it does not equate separate
// memory loads that could be mutated between two branches.
func sameCondExpr(stable bool, a, b ssa.Value, depth int) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil || depth > 8 {
		return false
	}
	switch x := a.(type) {
	case *ssa.Const:
		y, ok := b.(*ssa.Const)
		if !ok {
			return false
		}
		if x.IsNil() && y.IsNil() {
			return true
		}
		return x.Value != nil && y.Value != nil &&
			x.Value.Kind() == y.Value.Kind() &&
			types.Identical(x.Type(), y.Type()) &&
			constant.Compare(x.Value, token.EQL, y.Value)
	case *ssa.BinOp:
		y, ok := b.(*ssa.BinOp)
		if !ok || x.Op != y.Op {
			return false
		}
		if sameCondExpr(stable, x.X, y.X, depth+1) && sameCondExpr(stable, x.Y, y.Y, depth+1) {
			return true
		}
		if x.Op == token.EQL || x.Op == token.NEQ {
			return sameCondExpr(stable, x.X, y.Y, depth+1) && sameCondExpr(stable, x.Y, y.X, depth+1)
		}
		return false
	case *ssa.UnOp:
		y, ok := b.(*ssa.UnOp)
		if !ok || x.Op != y.Op || x.Op == token.ARROW {
			return false
		}
		if stable && x.Op == token.MUL {
			alloc, ok := x.X.(*ssa.Alloc)
			return ok && x.X == y.X && isImmutableAllocForLoads(alloc, x, y)
		}
		return sameCondExpr(stable, x.X, y.X, depth+1)
	case *ssa.FieldAddr:
		y, ok := b.(*ssa.FieldAddr)
		return !stable && ok && x.Field == y.Field && sameCondExpr(false, x.X, y.X, depth+1)
	case *ssa.IndexAddr:
		y, ok := b.(*ssa.IndexAddr)
		return !stable && ok && sameCondExpr(false, x.X, y.X, depth+1) && sameCondExpr(false, x.Index, y.Index, depth+1)
	case *ssa.Lookup:
		y, ok := b.(*ssa.Lookup)
		return !stable && ok && x.CommaOk == y.CommaOk && sameCondExpr(false, x.X, y.X, depth+1) && sameCondExpr(false, x.Index, y.Index, depth+1)
	case *ssa.Call:
		y, ok := b.(*ssa.Call)
		if !ok {
			return false
		}
		bx, ok1 := x.Call.Value.(*ssa.Builtin)
		by, ok2 := y.Call.Value.(*ssa.Builtin)
		if !ok1 || !ok2 || bx.Name() != by.Name() || (bx.Name() != "len" && bx.Name() != "cap") {
			return false
		}
		if len(x.Call.Args) != 1 || len(y.Call.Args) != 1 {
			return false
		}
		if stable && !isStableLenType(x.Call.Args[0].Type()) {
			return false
		}
		return sameCondExpr(stable, x.Call.Args[0], y.Call.Args[0], depth+1)
	}
	return false
}
