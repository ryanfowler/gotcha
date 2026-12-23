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

// checkGoroutineLeaks reports goroutines that perform unconditional blocking
// sends on a local channel while the spawning function can return without
// receiving enough values to unblock them (for example, an unbuffered channel
// on an early return or select timeout, multiple goroutines racing into a
// smaller buffer, or a goroutine sending more values than the buffer holds).
func (c *checker) checkGoroutineLeaks() {
	for _, fn := range c.prog.Funcs {
		// The goroutines of a command stop when the command stops.
		if fn.Name() == "main" && fn.Parent() == nil && c.pass.Pkg.Name() == "main" {
			continue
		}
		if len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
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
				c.checkLocalChanLeak(fn, mc, chanCap)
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

func (c *checker) checkLocalChanLeak(fn *ssa.Function, mc *ssa.MakeChan, chanCap int) {
	u := inspectLocalChan(fn, mc)
	if u.escaped || len(u.gos) == 0 {
		return
	}
	noStop := func(ssa.Instruction) bool { return false }
	// Skip when any receive or select on the channel is inside a CFG cycle
	// (e.g. a counter loop `for i := 0; i < 2; i++ { select { ... } }` where
	// the loop-exit path without receiving is infeasible).
	for _, r := range u.recvOps {
		if engine.Reaches(r, r, noStop, nil) {
			return
		}
	}
	for _, sr := range u.selects {
		if engine.Reaches(sr.sel, sr.sel, noStop, nil) {
			return
		}
	}

	type resolvedSender struct {
		chanGoSender
		sends []chanSendSite
	}
	var senders []resolvedSender
	for _, g := range u.gos {
		if unreachableBlock(g.goInstr.Block()) {
			return
		}
		// Skip fan-out loops (`for ... { go ... }` followed by `for ... { <-ch }`)
		// where the two loops have correlated iteration counts.
		if engine.Reaches(g.goInstr, g.goInstr, noStop, nil) {
			return
		}
		// Verify g.goChan does not escape or get received inside g.goFn, and
		// collect all blocking sends that dominate every normal Return of g.goFn.
		sends, ok := findUnconditionalChanSends(g.goFn, g.goChan)
		if !ok {
			return
		}
		if len(sends) > 0 {
			senders = append(senders, resolvedSender{chanGoSender: g, sends: sends})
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
			stopInstrs := make(map[ssa.Instruction]bool, len(u.recvOps))
			for _, r := range u.recvOps {
				stopInstrs[r] = true
			}
			blockedEdges := make(map[cfgEdge]bool)
			for _, sr := range u.selects {
				if sr.sel.Blocking && len(sr.sel.States) == 1 {
					stopInstrs[sr.sel] = true
					continue
				}
				for _, e := range selectCaseEdges(sr.sel, sr.caseIdx) {
					blockedEdges[cfgEdge{e[0], e[1]}] = true
				}
			}
			stop := func(instr ssa.Instruction) bool {
				if stopInstrs[instr] {
					return true
				}
				if call, ok := instr.(*ssa.Call); ok && isNoReturnCall(call) {
					return true
				}
				return false
			}
			infeasible := infeasibleEdgeFromGo(g.goInstr)
			blocked := func(from, to *ssa.BasicBlock) bool {
				return blockedEdges[cfgEdge{from, to}] || infeasible(from, to)
			}
			send := g.sends[0].send
			causes := alternativesOf(g.goInstr)
			for _, b := range fn.Blocks {
				if unreachableBlock(b) {
					continue
				}
				for _, instr := range b.Instrs {
					ret, ok := instr.(*ssa.Return)
					if !ok || !reachesWithCause(g.goInstr, ret, stop, blocked, causes) {
						continue
					}
					c.emitSendLeak(fn, mc, g.goInstr, send, ret, 0, 1, 1, 0)
					return
				}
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
	stopRecv := make(map[ssa.Instruction]bool, len(u.recvOps))
	for _, r := range u.recvOps {
		stopRecv[r] = true
	}
	recvEdges := make(map[cfgEdge]bool)
	for _, sr := range u.selects {
		if sr.sel.Blocking && len(sr.sel.States) == 1 {
			stopRecv[sr.sel] = true
			continue
		}
		edges := selectCaseEdges(sr.sel, sr.caseIdx)
		if len(edges) == 0 {
			// Conservative fallback if the select case branch could not be matched.
			stopRecv[sr.sel] = true
			continue
		}
		for _, e := range edges {
			recvEdges[cfgEdge{e[0], e[1]}] = true
		}
	}

	for _, b := range fn.Blocks {
		if unreachableBlock(b) {
			continue
		}
		for _, instr := range b.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok {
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
			if gotRecvs, leaked := reachesWithFewerReceives(mc, ret, need, stopRecv, recvEdges); leaked {
				var targetGo *ssa.Go
				var targetSend *ssa.Send
				if len(domSenders) == 1 {
					targetGo = domSenders[0].goInstr
					idx := chanCap + gotRecvs
					if idx >= len(domSenders[0].sends) {
						idx = len(domSenders[0].sends) - 1
					}
					targetSend = domSenders[0].sends[idx].send
				} else {
					last := domSenders[len(domSenders)-1]
					targetGo = last.goInstr
					targetSend = last.sends[0].send
				}
				c.emitSendLeak(fn, mc, targetGo, targetSend, ret, chanCap, len(domSenders), totalSends, gotRecvs)
				return
			}
		}
	}
}

func (c *checker) emitSendLeak(fn *ssa.Function, mc *ssa.MakeChan, goInstr *ssa.Go, send *ssa.Send, ret *ssa.Return, chanCap, numSenders, totalSends, gotRecvs int) {
	retPos := ret.Pos()
	if !retPos.IsValid() {
		retPos = ret.Block().Instrs[len(ret.Block().Instrs)-1].Pos()
	}
	if chanCap == 0 && numSenders == 1 && totalSends == 1 && gotRecvs == 0 {
		evidence := []report.Evidence{
			{Pos: mc.Pos(), Label: "unbuffered channel created here"},
			{Pos: goInstr.Pos(), Label: "goroutine started here"},
			{Pos: send.Pos(), Label: "goroutine blocks sending on unbuffered channel here", Kind: report.StepConflict},
		}
		if retPos.IsValid() {
			evidence = append(evidence, report.Evidence{
				Pos:   retPos,
				Label: "caller can return here without receiving",
				Kind:  report.StepConflict,
			})
		}
		msg := fmt.Sprintf("goroutine started at %s blocks forever sending on unbuffered channel created at %s if caller returns at %s without receiving; buffer the channel or select on context cancellation",
			c.at(goInstr.Pos()), c.at(mc.Pos()), c.at(retPos))
		if !retPos.IsValid() {
			msg = fmt.Sprintf("goroutine started at %s blocks forever sending on unbuffered channel created at %s if caller returns without receiving; buffer the channel or select on context cancellation",
				c.at(goInstr.Pos()), c.at(mc.Pos()))
		}
		c.emit(fn, report.RuleGoroutineLeak, send.Pos(), "goroutine-leak",
			"goroutine leaks on unbuffered channel send",
			msg,
			evidence)
		return
	}
	chanDesc := fmt.Sprintf("channel (cap %d)", chanCap)
	if chanCap == 0 {
		chanDesc = "unbuffered channel"
	}
	evidence := []report.Evidence{
		{Pos: mc.Pos(), Label: chanDesc + " created here"},
		{Pos: goInstr.Pos(), Label: "goroutine started here"},
		{Pos: send.Pos(), Label: "goroutine blocks sending on " + chanDesc + " here", Kind: report.StepConflict},
	}
	if retPos.IsValid() {
		evidence = append(evidence, report.Evidence{
			Pos:   retPos,
			Label: fmt.Sprintf("caller can return here after %d receive(s) (%d send(s) require at least %d)", gotRecvs, totalSends, totalSends-chanCap),
			Kind:  report.StepConflict,
		})
	}
	where := ""
	if retPos.IsValid() {
		where = " at " + c.at(retPos)
	}
	subject := fmt.Sprintf("goroutine started at %s", c.at(goInstr.Pos()))
	if numSenders > 1 {
		subject = fmt.Sprintf("one of %d sender goroutines (e.g. started at %s)", numSenders, c.at(goInstr.Pos()))
	}
	msg := fmt.Sprintf("%s blocks forever sending on %s created at %s: %d unconditional send(s) exceed capacity plus %d receive(s) when caller returns%s; increase the buffer size or select on context cancellation",
		subject, chanDesc, c.at(mc.Pos()), totalSends, gotRecvs, where)
	c.emit(fn, report.RuleGoroutineLeak, send.Pos(), "goroutine-leak",
		"goroutine leaks on channel send",
		msg,
		evidence)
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
	type state struct {
		block *ssa.BasicBlock
		recvs int
		phis  phiFacts
	}
	tested := testedPhis(mc.Parent())
	visited := make(map[state]bool)
	queue := []state{{block: mc.Block(), recvs: 0}}
	visited[queue[0]] = true
	startAfterMC := true

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		recvs := cur.recvs
		startIdx := 0
		if startAfterMC {
			startAfterMC = false
			for i, instr := range cur.block.Instrs {
				if instr == mc {
					startIdx = i + 1
					break
				}
			}
		}
		dead := false
		for i := startIdx; i < len(cur.block.Instrs); i++ {
			instr := cur.block.Instrs[i]
			if instr == ret {
				return recvs, true
			}
			if call, ok := instr.(*ssa.Call); ok && isNoReturnCall(call) {
				dead = true
				break
			}
			if stopRecv[instr] {
				recvs++
				if recvs >= need {
					dead = true
					break
				}
			}
		}
		if dead {
			continue
		}
		answer := func(f fact) (holds, known bool) { return f.answer(cur.phis, tested) }
		for _, succ := range cur.block.Succs {
			if f, ok := factAfter(cur.block, succ); ok {
				if holds, known := answer(f); known && holds != f.holds {
					continue // the path set a variable that excludes this branch
				}
			}
			nextRecvs := recvs
			if recvEdges[cfgEdge{from: cur.block, to: succ}] {
				nextRecvs++
				if nextRecvs >= need {
					continue
				}
			}
			next := state{succ, nextRecvs, enter(cur.phis, tested, edge{cur.block, succ}, answer)}
			if !visited[next] {
				visited[next] = true
				queue = append(queue, next)
			}
		}
	}
	return 0, false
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
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && soleAllocStore(fn, alloc) == x {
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
				argIdx := -1
				for i, a := range x.Call.Args {
					if a == v {
						if argIdx >= 0 {
							u.escaped = true
							break
						}
						argIdx = i
					}
				}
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
			goInstr := soleGoOfClosure(x)
			if goInstr == nil || goInstr.Parent() != fn {
				u.escaped = true
				continue
			}
			fvIdx := -1
			for i, b := range x.Bindings {
				if b == alloc {
					if fvIdx >= 0 {
						u.escaped = true
						break
					}
					fvIdx = i
				}
			}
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

func soleAllocStore(fn *ssa.Function, alloc *ssa.Alloc) *ssa.Store {
	refs := alloc.Referrers()
	if refs == nil {
		return nil
	}
	var st *ssa.Store
	for _, r := range *refs {
		if s, ok := r.(*ssa.Store); ok && s.Addr == alloc {
			if st != nil || s.Parent() != fn {
				return nil
			}
			st = s
		}
	}
	return st
}

func soleGoOfClosure(mc *ssa.MakeClosure) *ssa.Go {
	refs := mc.Referrers()
	if refs == nil {
		return nil
	}
	var g *ssa.Go
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Go:
			if x.Call.Value != mc || g != nil {
				return nil
			}
			g = x
		default:
			return nil
		}
	}
	return g
}

// findUnconditionalChanSends verifies that ch does not escape or get received
// inside goFn (permitting only Send, FreeVar loads, ChangeType, close, and
// DebugRef) and returns all blocking *ssa.Send instructions on ch that
// dominate every normal *ssa.Return of goFn.
type chanSendSite struct {
	send       *ssa.Send
	deferInstr *ssa.Defer // nil for direct sends in goFn
}

func findUnconditionalChanSends(goFn *ssa.Function, ch ssa.Value) ([]chanSendSite, bool) {
	return findUnconditionalChanSendsDepth(goFn, ch, 0)
}

func isExitDefer(d *ssa.Defer) bool {
	if callee := d.Call.StaticCallee(); callee != nil && callee.Pkg != nil && callee.Pkg.Pkg != nil {
		switch callee.Pkg.Pkg.Path() {
		case "os", "syscall":
			return callee.Name() == "Exit"
		case "log":
			return len(callee.Name()) >= 5 && callee.Name()[:5] == "Fatal"
		}
	}
	return false
}

func findUnconditionalChanSendsDepth(goFn *ssa.Function, ch ssa.Value, depth int) ([]chanSendSite, bool) {
	// Collect all SSA values inside goFn representing ch (either ch directly if
	// it is a Parameter, or loads *fv if ch is a *ssa.FreeVar, plus ChangeType),
	// rejecting any escape, nested capture, receive, or call.
	type deferredSend struct {
		def   *ssa.Defer
		sends []chanSendSite
	}
	var deferSends []deferredSend
	var deferCloses []*ssa.Defer
	seenDefer := make(map[*ssa.Defer]bool)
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
					return nil, false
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
				return nil, false
			case *ssa.ChangeType:
				if x.X == cur && x.Parent() == goFn {
					if !seen[x] {
						seen[x] = true
						chVals[x] = true
						queue = append(queue, x)
					}
					continue
				}
				return nil, false
			case *ssa.Call:
				// Permit close(ch) after send, but reject any other call.
				if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" &&
					len(x.Call.Args) == 1 && x.Call.Args[0] == cur && x.Parent() == goFn {
					continue
				}
				return nil, false
			case *ssa.Defer:
				// Permit defer close(ch).
				if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" &&
					len(x.Call.Args) == 1 && x.Call.Args[0] == cur && x.Parent() == goFn {
					deferCloses = append(deferCloses, x)
					continue
				}
				// Permit defer sendHelper(ch, ...) for a same-package helper.
				if depth == 0 && x.Parent() == goFn && !x.Call.IsInvoke() {
					if callee := x.Call.StaticCallee(); callee != nil && callee != goFn && callee.Pkg == goFn.Pkg && len(callee.Blocks) > 0 {
						argIdx := -1
						matched := 0
						for i, arg := range x.Call.Args {
							if arg == cur {
								argIdx = i
								matched++
							}
						}
						if matched == 1 && argIdx < len(callee.Params) {
							sub, ok := findUnconditionalChanSendsDepth(callee, callee.Params[argIdx], depth+1)
							if !ok {
								return nil, false
							}
							if len(sub) > 0 && !seenDefer[x] {
								seenDefer[x] = true
								for i := range sub {
									sub[i].deferInstr = x
								}
								deferSends = append(deferSends, deferredSend{def: x, sends: sub})
							}
							continue
						}
					}
				}
				return nil, false
			case *ssa.MakeClosure:
				// Permit a deferred closure `defer func() { ch <- v }()` inside goFn.
				if depth == 0 && x.Parent() == goFn {
					if d := soleDeferOfClosure(x); d != nil && d.Parent() == goFn {
						if lit, ok := x.Fn.(*ssa.Function); ok && len(lit.Blocks) > 0 {
							idx := -1
							matched := 0
							for i, b := range x.Bindings {
								if b == cur {
									idx = i
									matched++
								}
							}
							if matched == 1 && idx < len(lit.FreeVars) {
								sub, ok := findUnconditionalChanSendsDepth(lit, lit.FreeVars[idx], depth+1)
								if !ok {
									return nil, false
								}
								if len(sub) > 0 && !seenDefer[d] {
									seenDefer[d] = true
									for i := range sub {
										sub[i].deferInstr = d
									}
									deferSends = append(deferSends, deferredSend{def: d, sends: sub})
								}
								continue
							}
						}
					}
				}
				return nil, false
			default:
				// Reject Go, Store, Select, UnOp(ARROW), Return, etc.
				return nil, false
			}
		}
	}

	var sends []*ssa.Send
	var rets []*ssa.Return
	var deferExits []*ssa.Defer
	for _, b := range goFn.Blocks {
		if unreachableBlock(b) {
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
					deferExits = append(deferExits, x)
				}
			case *ssa.Return:
				rets = append(rets, x)
			}
		}
	}
	if (len(sends) == 0 && len(deferSends) == 0) || len(rets) == 0 {
		return nil, true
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
	noStop := func(ssa.Instruction) bool { return false }
	for _, ds := range deferSends {
		if unreachableBlock(ds.def.Block()) || engine.Reaches(ds.def, ds.def, noStop, nil) {
			continue
		}
		ok := true
		for _, ret := range rets {
			if !engine.Dominates(ds.def, ret) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		blockedByLater := false
		for _, dc := range deferCloses {
			if dc != ds.def && !unreachableBlock(dc.Block()) && engine.Dominates(ds.def, dc) {
				blockedByLater = true
				break
			}
		}
		if !blockedByLater {
			for _, de := range deferExits {
				if de != ds.def && !unreachableBlock(de.Block()) && engine.Dominates(ds.def, de) {
					blockedByLater = true
					break
				}
			}
		}
		if blockedByLater {
			continue
		}
		domSends = append(domSends, ds.sends...)
	}
	return domSends, true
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
					if sameCondExpr(ci.cond, cj.cond, 0) || negatedCondExpr(ci.cond, cj.cond) {
						return true
					}
				}
			}
		}
	}
	return false
}

func negatedCondExpr(a, b ssa.Value) bool {
	if ua, ok := a.(*ssa.UnOp); ok && ua.Op == token.NOT && sameCondExpr(ua.X, b, 0) {
		return true
	}
	if ub, ok := b.(*ssa.UnOp); ok && ub.Op == token.NOT && sameCondExpr(a, ub.X, 0) {
		return true
	}
	ba, ok1 := a.(*ssa.BinOp)
	bb, ok2 := b.(*ssa.BinOp)
	if !ok1 || !ok2 {
		return false
	}
	var opposite token.Token
	switch ba.Op {
	case token.EQL:
		opposite = token.NEQ
	case token.NEQ:
		opposite = token.EQL
	case token.LSS:
		opposite = token.GEQ
	case token.GEQ:
		opposite = token.LSS
	case token.GTR:
		opposite = token.LEQ
	case token.LEQ:
		opposite = token.GTR
	default:
		return false
	}
	if bb.Op != opposite {
		return false
	}
	if sameCondExpr(ba.X, bb.X, 0) && sameCondExpr(ba.Y, bb.Y, 0) {
		return true
	}
	return (ba.Op == token.EQL || ba.Op == token.NEQ) &&
		sameCondExpr(ba.X, bb.Y, 0) && sameCondExpr(ba.Y, bb.X, 0)
}

// senderSignalsCompletionChan reports whether goFn closes or sends on another
// channel created in fn (distinct from dataChan) after lastSend, and fn
// receives from that channel.
func senderSignalsCompletionChan(fn *ssa.Function, dataChan *ssa.MakeChan, goInstr *ssa.Go, goFn *ssa.Function, lastSend chanSendSite) bool {
	var signaled []ssa.Value
	for _, b := range goFn.Blocks {
		if unreachableBlock(b) {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Send:
				if lastSend.deferInstr == nil && x != lastSend.send && engine.Dominates(lastSend.send, x) {
					signaled = append(signaled, x.Chan)
				}
			case *ssa.Call:
				if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" && len(x.Call.Args) == 1 && lastSend.deferInstr == nil && engine.Dominates(lastSend.send, x) {
					signaled = append(signaled, x.Call.Args[0])
				}
			case *ssa.Defer:
				if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" && len(x.Call.Args) == 1 {
					// If lastSend is deferred, defer close(done) only runs AFTER
					// lastSend under LIFO when registered BEFORE lastSend.deferInstr.
					if lastSend.deferInstr == nil || (x != lastSend.deferInstr && engine.Dominates(x, lastSend.deferInstr)) {
						signaled = append(signaled, x.Call.Args[0])
					}
				}
			}
		}
	}
	// If lastSend is inside a deferred closure, also check sends/closes on other
	// channels inside that closure dominated by lastSend.send.
	if lastSend.deferInstr != nil && lastSend.send.Parent() != goFn {
		if mc, ok := lastSend.deferInstr.Call.Value.(*ssa.MakeClosure); ok {
			if lit, ok := mc.Fn.(*ssa.Function); ok && lit == lastSend.send.Parent() {
				resolveFromLit := func(v ssa.Value) ssa.Value {
					for range 4 {
						switch x := v.(type) {
						case *ssa.UnOp:
							if x.Op == token.MUL {
								v = x.X
								continue
							}
						case *ssa.ChangeType:
							v = x.X
							continue
						case *ssa.FreeVar:
							for i, fv := range lit.FreeVars {
								if fv == x && i < len(mc.Bindings) {
									return mc.Bindings[i]
								}
							}
							return nil
						}
						break
					}
					return nil
				}
				for _, b := range lit.Blocks {
					if unreachableBlock(b) {
						continue
					}
					for _, instr := range b.Instrs {
						switch x := instr.(type) {
						case *ssa.Send:
							if x != lastSend.send && engine.Dominates(lastSend.send, x) {
								if outer := resolveFromLit(x.Chan); outer != nil {
									signaled = append(signaled, outer)
								}
							}
						case *ssa.Call:
							if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" && len(x.Call.Args) == 1 && engine.Dominates(lastSend.send, x) {
								if outer := resolveFromLit(x.Call.Args[0]); outer != nil {
									signaled = append(signaled, outer)
								}
							}
						}
					}
				}
			}
		}
	}
	if len(signaled) == 0 {
		return false
	}
	var bindings []ssa.Value
	if mc, ok := goInstr.Call.Value.(*ssa.MakeClosure); ok {
		bindings = mc.Bindings
	}
	resolveToCallerChan := func(v ssa.Value) ssa.Value {
		for range 4 {
			switch x := v.(type) {
			case *ssa.UnOp:
				if x.Op == token.MUL {
					v = x.X
					continue
				}
			case *ssa.ChangeType:
				v = x.X
				continue
			case *ssa.FreeVar:
				for i, fv := range goFn.FreeVars {
					if fv == x && i < len(bindings) {
						if alloc, ok := bindings[i].(*ssa.Alloc); ok {
							if st := soleAllocStore(fn, alloc); st != nil {
								return st.Val
							}
						}
					}
				}
				return nil
			case *ssa.Parameter:
				for i, p := range goFn.Params {
					if p == x && i < len(goInstr.Call.Args) {
						return goInstr.Call.Args[i]
					}
				}
				return nil
			}
			break
		}
		return nil
	}
	for _, s := range signaled {
		callerCh := resolveToCallerChan(s)
		if callerCh == nil || callerCh == dataChan {
			continue
		}
		if fnReceivesFrom(fn, callerCh) {
			return true
		}
	}
	return false
}

func fnReceivesFrom(fn *ssa.Function, ch ssa.Value) bool {
	seen := map[ssa.Value]bool{ch: true}
	queue := []ssa.Value{ch}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		refs := cur.Referrers()
		if refs == nil {
			continue
		}
		for _, r := range *refs {
			switch x := r.(type) {
			case *ssa.UnOp:
				if x.Op == token.ARROW && x.X == cur && x.Parent() == fn {
					return true
				}
				if x.Op == token.MUL && x.X == cur && x.Parent() == fn && !seen[x] {
					seen[x] = true
					queue = append(queue, x)
				}
			case *ssa.Select:
				if x.Parent() == fn {
					for _, st := range x.States {
						if st.Chan == cur && st.Dir == types.RecvOnly {
							return true
						}
					}
				}
			case *ssa.ChangeType:
				if x.X == cur && !seen[x] {
					seen[x] = true
					queue = append(queue, x)
				}
			case *ssa.Store:
				if x.Val == cur && x.Parent() == fn {
					if alloc, ok := x.Addr.(*ssa.Alloc); ok && soleAllocStore(fn, alloc) == x && !seen[alloc] {
						seen[alloc] = true
						queue = append(queue, alloc)
					}
				}
			}
		}
	}
	return false
}

// normCond is a canonicalized branch condition (either a boolean value or a
// binary comparison) with its polarity.
type normCond struct {
	branch *ssa.If
	op     token.Token // token.ILLEGAL for bare boolean values; otherwise EQL, LSS, or unnormalized comparison
	x, y   ssa.Value
	taken  bool
}

func isIntOrStringType(t types.Type) bool {
	if t == nil {
		return false
	}
	b, ok := t.Underlying().(*types.Basic)
	return ok && (b.Info()&types.IsInteger != 0 || b.Info()&types.IsString != 0)
}

func isLenOrCapCall(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	b, ok := call.Call.Value.(*ssa.Builtin)
	return ok && (b.Name() == "len" || b.Name() == "cap")
}

func intConstVal(v ssa.Value) (int64, bool) {
	k, ok := v.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.Int {
		return 0, false
	}
	return constant.Int64Val(k.Value)
}

func boolConstVal(v ssa.Value) (bool, bool) {
	k, ok := v.(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.Bool {
		return false, false
	}
	return constant.BoolVal(k.Value), true
}

func normalizeCond(branch *ssa.If, cond ssa.Value, taken bool) normCond {
	for {
		un, ok := cond.(*ssa.UnOp)
		if !ok || un.Op != token.NOT {
			break
		}
		cond, taken = un.X, !taken
	}
	bin, ok := cond.(*ssa.BinOp)
	if !ok {
		return normCond{branch: branch, op: token.ILLEGAL, x: cond, taken: taken}
	}
	op, x, y := bin.Op, bin.X, bin.Y
	if op == token.NEQ {
		op, taken = token.EQL, !taken
	} else if isIntOrStringType(x.Type()) && isIntOrStringType(y.Type()) {
		switch op {
		case token.GEQ:
			op, taken = token.LSS, !taken
		case token.GTR:
			op, x, y = token.LSS, y, x
		case token.LEQ:
			op, x, y, taken = token.LSS, y, x, !taken
		}
		// len/cap are always >= 0, so 0 < len(s) <=> len(s) != 0 and
		// len(s) < 1 <=> len(s) == 0.
		if op == token.LSS {
			if n, ok := intConstVal(x); ok && n == 0 && isLenOrCapCall(y) {
				op, x, y, taken = token.EQL, y, x, !taken
			} else if n, ok := intConstVal(y); ok && n == 1 && isLenOrCapCall(x) {
				return normCond{branch: branch, op: token.EQL, x: x, y: ssa.NewConst(constant.MakeInt64(0), y.Type()), taken: taken}
			}
		}
	}
	return normCond{branch: branch, op: op, x: x, y: y, taken: taken}
}

func sameNormCondExpr(a, b normCond, eq func(ssa.Value, ssa.Value, int) bool) bool {
	if a.op != b.op {
		return false
	}
	if a.op == token.ILLEGAL {
		return eq(a.x, b.x, 0)
	}
	if eq(a.x, b.x, 0) && eq(a.y, b.y, 0) {
		return true
	}
	if a.op == token.EQL || a.op == token.NEQ {
		return eq(a.x, b.y, 0) && eq(a.y, b.x, 0)
	}
	return false
}

// contradictsNormCond reports whether two normalized conditions from distinct
// branches cannot both hold.
func contradictsNormCond(a, b normCond) bool {
	if a.branch == b.branch {
		return false
	}
	if sameNormCondExpr(a, b, sameStableCondExpr) {
		return a.taken != b.taken
	}
	// Mutually exclusive comparisons on the same stable non-float operands:
	// x < y (true) contradicts x == y (true) and y < x (true).
	if a.taken && b.taken {
		if a.op == token.LSS && b.op == token.EQL {
			if (sameStableCondExpr(a.x, b.x, 0) && sameStableCondExpr(a.y, b.y, 0)) ||
				(sameStableCondExpr(a.x, b.y, 0) && sameStableCondExpr(a.y, b.x, 0)) {
				return true
			}
		}
		if b.op == token.LSS && a.op == token.EQL {
			if (sameStableCondExpr(b.x, a.x, 0) && sameStableCondExpr(b.y, a.y, 0)) ||
				(sameStableCondExpr(b.x, a.y, 0) && sameStableCondExpr(b.y, a.x, 0)) {
				return true
			}
		}
		if a.op == token.LSS && b.op == token.LSS {
			if sameStableCondExpr(a.x, b.y, 0) && sameStableCondExpr(a.y, b.x, 0) {
				return true
			}
		}
	}
	return false
}

// infeasibleEdgeFromGo returns a CFG edge predicate that reports whether taking
// edge from -> to is impossible on any execution path that ran goInstr, because:
//  1. the edge's branch condition contradicts a dominating condition of goInstr
//     (e.g. `if err == nil { go ... }; if err != nil { return err }`), or
//  2. the branch tests a bool *ssa.Phi flag that is guaranteed to have the
//     opposite value whenever goInstr ran (e.g. `started := false; if a { started = true; go ... }; if started { close(ch) }`).
func infeasibleEdgeFromGo(goInstr *ssa.Go) func(from, to *ssa.BasicBlock) bool {
	never := func(_, _ *ssa.BasicBlock) bool { return false }
	// Do not compare conditions across loop iterations: one SSA value holds a
	// fresh result on each pass.
	if engine.Reaches(goInstr, goInstr, func(ssa.Instruction) bool { return false }, nil) {
		return never
	}
	var goConds []normCond
	engine.Conditions(goInstr, func(branch *ssa.If, taken bool) {
		goConds = append(goConds, normalizeCond(branch, branch.Cond, taken))
	})
	if len(goConds) == 0 {
		return never
	}
	cache := make(map[cfgEdge]bool)
	return func(from, to *ssa.BasicBlock) bool {
		if len(from.Instrs) == 0 || len(from.Succs) != 2 || from.Succs[0] == from.Succs[1] {
			return false
		}
		branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		if !ok {
			return false
		}
		key := cfgEdge{from, to}
		if res, seen := cache[key]; seen {
			return res
		}
		taken := from.Succs[0] == to
		nc := normalizeCond(branch, branch.Cond, taken)
		infeasible := false
		for _, gc := range goConds {
			if contradictsNormCond(gc, nc) {
				infeasible = true
				break
			}
		}
		if !infeasible && phiCorrelatedWithGo(branch.Cond, !taken, goInstr) {
			infeasible = true
		}
		cache[key] = infeasible
		return infeasible
	}
}

// phiCorrelatedWithGo reports whether a branch condition (after peeling !) is
// a bool *ssa.Phi that runs strictly after goInstr, is guaranteed to equal want
// on every path from goInstr (including any subsequent loop iterations), and is
// !want on at least one other incoming edge.
func phiCorrelatedWithGo(cond ssa.Value, want bool, goInstr *ssa.Go) bool {
	for {
		un, ok := cond.(*ssa.UnOp)
		if !ok || un.Op != token.NOT {
			break
		}
		cond, want = un.X, !want
	}
	phi, ok := cond.(*ssa.Phi)
	if !ok || len(phi.Edges) < 2 {
		return false
	}
	noStop := func(ssa.Instruction) bool { return false }
	if engine.Reaches(phi, goInstr, noStop, nil) {
		return false
	}
	hasOpposite := false
	reachedFromGo := false
	for i, edge := range phi.Edges {
		pred := phi.Block().Preds[i]
		if len(pred.Instrs) == 0 {
			return false
		}
		predTerm := pred.Instrs[len(pred.Instrs)-1]
		fromGo := goInstr.Block() == pred || engine.Reaches(goInstr, predTerm, noStop, nil)
		val, isBool := boolConstVal(edge)
		if fromGo {
			reachedFromGo = true
			if !isBool || val != want {
				return false
			}
		} else if isBool && val != want {
			hasOpposite = true
		}
	}
	return reachedFromGo && hasOpposite
}

// maxAlternatives limits the number of states that reachesWithCause examines for each block.
const maxAlternatives = 6

// alternativesOf returns the facts of which at least one is true when instr runs, as a and b in
// "if a || b { go f() }". It returns nil if they are not known, or can change later.
func alternativesOf(instr ssa.Instruction) []fact {
	b := instr.Block()
	for len(b.Preds) == 1 && len(b.Preds[0].Succs) == 1 {
		b = b.Preds[0]
	}
	if len(b.Preds) < 2 || len(b.Preds) > maxAlternatives {
		return nil // infeasibleEdgeFromGo knows a single condition
	}
	var facts []fact
	for _, pred := range b.Preds {
		f, ok := factAfter(pred, b)
		if !ok || !f.fixed() {
			return nil
		}
		facts = append(facts, f)
	}
	return facts
}

// reachesWithCause reports whether a path leads from one instruction to another as engine.Reaches
// does, and leaves at least one of the causes of from possible. Without causes, each path is
// correct.
func reachesWithCause(from, to ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool, causes []fact) bool {
	type state struct {
		block    *ssa.BasicBlock
		excluded uint // a bit for each cause that a branch of the path excludes
	}
	if len(causes) == 0 {
		return engine.Reaches(from, to, stop, blocked)
	}
	all := uint(1)<<len(causes) - 1
	start := state{from.Block(), 0}
	seen := map[state]bool{}
	var visit func(s state, instrs []ssa.Instruction) bool
	visit = func(s state, instrs []ssa.Instruction) bool {
		for _, instr := range instrs {
			if instr == to {
				return true
			}
			if stop(instr) {
				return false
			}
		}
		for _, succ := range s.block.Succs {
			if blocked(s.block, succ) {
				continue
			}
			next := state{succ, s.excluded}
			if after, ok := factAfter(s.block, succ); ok {
				for i, cause := range causes {
					if cause.contradicts(after) {
						next.excluded |= 1 << i
					}
				}
			}
			if next.excluded == all || seen[next] {
				continue
			}
			seen[next] = true
			if visit(next, succ.Instrs) {
				return true
			}
		}
		return false
	}
	return visit(start, start.block.Instrs[slices.Index(start.block.Instrs, from)+1:])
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
				if gc.branch != branch && gc.taken == taken && sameCondExpr(gc.cond, branch.Cond, 0) {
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

// sameStableCondExpr reports whether two SSA values are guaranteed to have the
// same value without equating separate memory loads that could be mutated
// between two branches.
func sameStableCondExpr(a, b ssa.Value, depth int) bool {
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
		if sameStableCondExpr(x.X, y.X, depth+1) && sameStableCondExpr(x.Y, y.Y, depth+1) {
			return true
		}
		if x.Op == token.EQL || x.Op == token.NEQ {
			return sameStableCondExpr(x.X, y.Y, depth+1) && sameStableCondExpr(x.Y, y.X, depth+1)
		}
		return false
	case *ssa.UnOp:
		y, ok := b.(*ssa.UnOp)
		if !ok || x.Op != y.Op || x.Op == token.ARROW {
			return false
		}
		if x.Op == token.MUL {
			alloc, ok := x.X.(*ssa.Alloc)
			return ok && x.X == y.X && isImmutableAllocForLoads(alloc, x, y)
		}
		return sameStableCondExpr(x.X, y.X, depth+1)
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
		if !isStableLenType(x.Call.Args[0].Type()) {
			return false
		}
		return sameStableCondExpr(x.Call.Args[0], y.Call.Args[0], depth+1)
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
	refs := alloc.Referrers()
	if refs == nil {
		return false
	}
	var soleStore *ssa.Store
	for _, ref := range *refs {
		switch x := ref.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			if x.Op != token.MUL {
				return false
			}
		case *ssa.Store:
			if x.Addr != alloc || soleStore != nil {
				return false
			}
			soleStore = x
		case *ssa.MakeClosure:
			fn, ok := x.Fn.(*ssa.Function)
			if !ok {
				return false
			}
			for i, bind := range x.Bindings {
				if bind != alloc {
					continue
				}
				fv := fn.FreeVars[i]
				fvRefs := fv.Referrers()
				if fvRefs == nil {
					continue
				}
				for _, fvRef := range *fvRefs {
					switch fx := fvRef.(type) {
					case *ssa.DebugRef:
					case *ssa.UnOp:
						if fx.Op != token.MUL {
							return false
						}
					default:
						return false
					}
				}
			}
		default:
			return false
		}
	}
	return soleStore != nil && engine.Dominates(soleStore, a) && engine.Dominates(soleStore, b)
}

// sameCondExpr reports whether two SSA values represent the same condition
// expression structurally (matching identical values, field loads, and
// binary/unary comparisons).
func sameCondExpr(a, b ssa.Value, depth int) bool {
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
		if sameCondExpr(x.X, y.X, depth+1) && sameCondExpr(x.Y, y.Y, depth+1) {
			return true
		}
		if x.Op == token.EQL || x.Op == token.NEQ {
			return sameCondExpr(x.X, y.Y, depth+1) && sameCondExpr(x.Y, y.X, depth+1)
		}
		return false
	case *ssa.UnOp:
		y, ok := b.(*ssa.UnOp)
		return ok && x.Op == y.Op && x.Op != token.ARROW && sameCondExpr(x.X, y.X, depth+1)
	case *ssa.FieldAddr:
		y, ok := b.(*ssa.FieldAddr)
		return ok && x.Field == y.Field && sameCondExpr(x.X, y.X, depth+1)
	case *ssa.IndexAddr:
		y, ok := b.(*ssa.IndexAddr)
		return ok && sameCondExpr(x.X, y.X, depth+1) && sameCondExpr(x.Index, y.Index, depth+1)
	case *ssa.Lookup:
		y, ok := b.(*ssa.Lookup)
		return ok && x.CommaOk == y.CommaOk && sameCondExpr(x.X, y.X, depth+1) && sameCondExpr(x.Index, y.Index, depth+1)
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
		return len(x.Call.Args) == 1 && len(y.Call.Args) == 1 && sameCondExpr(x.Call.Args[0], y.Call.Args[0], depth+1)
	}
	return false
}

// selectCaseEdges finds the CFG edge(s) taken when sel selects caseIdx
// (the branch where Extract(sel, 0) == caseIdx).
func selectCaseEdges(sel *ssa.Select, caseIdx int) [][2]*ssa.BasicBlock {
	refs := sel.Referrers()
	if refs == nil {
		return nil
	}
	var edges [][2]*ssa.BasicBlock
	for _, r := range *refs {
		ext, ok := r.(*ssa.Extract)
		if !ok || ext.Index != 0 || ext.Referrers() == nil {
			continue
		}
		for _, er := range *ext.Referrers() {
			cmp, ok := er.(*ssa.BinOp)
			if !ok || (cmp.Op != token.EQL && cmp.Op != token.NEQ) || cmp.Referrers() == nil {
				continue
			}
			var other ssa.Value
			if cmp.X == ext {
				other = cmp.Y
			} else if cmp.Y == ext {
				other = cmp.X
			} else {
				continue
			}
			kc, ok := other.(*ssa.Const)
			if !ok || kc.Value == nil {
				continue
			}
			n, ok := constant.Int64Val(kc.Value)
			if !ok || int(n) != caseIdx {
				continue
			}
			for _, cr := range *cmp.Referrers() {
				ifInstr, ok := cr.(*ssa.If)
				if !ok || ifInstr.Cond != cmp || len(ifInstr.Block().Succs) != 2 {
					continue
				}
				if cmp.Op == token.EQL {
					edges = append(edges, [2]*ssa.BasicBlock{ifInstr.Block(), ifInstr.Block().Succs[0]})
				} else {
					edges = append(edges, [2]*ssa.BasicBlock{ifInstr.Block(), ifInstr.Block().Succs[1]})
				}
			}
		}
	}
	return edges
}

func isNoReturnCall(call *ssa.Call) bool {
	if call.Call.IsInvoke() {
		return false
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return false
	}
	obj, ok := callee.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return false
	}
	switch obj.Pkg().Path() {
	case "os", "syscall":
		return obj.Name() == "Exit"
	case "log":
		return obj.Name() == "Fatal" || obj.Name() == "Fatalf" || obj.Name() == "Fatalln" ||
			obj.Name() == "Panic" || obj.Name() == "Panicf" || obj.Name() == "Panicln"
	case "runtime":
		return obj.Name() == "Goexit"
	}
	return false
}
