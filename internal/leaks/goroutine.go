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
		sends []*ssa.Send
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
		if !hasCorrelatedCondition(g.goInstr, u.recvOps, u.selects) {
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
			blocked := func(from, to *ssa.BasicBlock) bool {
				return blockedEdges[cfgEdge{from, to}]
			}
			send := g.sends[0]
			for _, b := range fn.Blocks {
				if unreachableBlock(b) {
					continue
				}
				for _, instr := range b.Instrs {
					ret, ok := instr.(*ssa.Return)
					if !ok || !engine.Reaches(g.goInstr, ret, stop, blocked) {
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
		if senderSignalsCompletionChan(fn, g.goInstr, g.goFn, g.sends[len(g.sends)-1]) {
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
					targetSend = domSenders[0].sends[idx]
				} else {
					last := domSenders[len(domSenders)-1]
					targetGo = last.goInstr
					targetSend = last.sends[0]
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
	}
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
		for _, succ := range cur.block.Succs {
			nextRecvs := recvs
			if recvEdges[cfgEdge{from: cur.block, to: succ}] {
				nextRecvs++
				if nextRecvs >= need {
					continue
				}
			}
			next := state{block: succ, recvs: nextRecvs}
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
func findUnconditionalChanSends(goFn *ssa.Function, ch ssa.Value) ([]*ssa.Send, bool) {
	// Collect all SSA values inside goFn representing ch (either ch directly if
	// it is a Parameter, or loads *fv if ch is a *ssa.FreeVar, plus ChangeType),
	// rejecting any escape, nested capture, receive, or call.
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
			default:
				// Reject MakeClosure (nested goroutine), Go, Store, Select,
				// UnOp(ARROW), Return, etc.
				return nil, false
			}
		}
	}

	var sends []*ssa.Send
	var rets []*ssa.Return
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
			case *ssa.Return:
				rets = append(rets, x)
			}
		}
	}
	if len(sends) == 0 || len(rets) == 0 {
		return nil, true
	}
	var domSends []*ssa.Send
	for _, s := range sends {
		ok := true
		for _, ret := range rets {
			if !engine.Dominates(s, ret) {
				ok = false
				break
			}
		}
		if ok {
			domSends = append(domSends, s)
		}
	}
	slices.SortFunc(domSends, func(a, b *ssa.Send) int {
		if engine.Dominates(a, b) {
			return -1
		}
		if engine.Dominates(b, a) {
			return 1
		}
		return 0
	})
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
// channel created in fn after lastSend, and fn receives from that channel.
func senderSignalsCompletionChan(fn *ssa.Function, goInstr *ssa.Go, goFn *ssa.Function, lastSend *ssa.Send) bool {
	var signaled []ssa.Value
	for _, b := range goFn.Blocks {
		if unreachableBlock(b) {
			continue
		}
		for _, instr := range b.Instrs {
			switch x := instr.(type) {
			case *ssa.Send:
				if x != lastSend && engine.Dominates(lastSend, x) {
					signaled = append(signaled, x.Chan)
				}
			case *ssa.Call:
				if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" && len(x.Call.Args) == 1 && engine.Dominates(lastSend, x) {
					signaled = append(signaled, x.Call.Args[0])
				}
			case *ssa.Defer:
				if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" && len(x.Call.Args) == 1 {
					signaled = append(signaled, x.Call.Args[0])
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
		if callerCh == nil {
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
		return x.Value != nil && y.Value != nil && constant.Compare(x.Value, token.EQL, y.Value)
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
		return ok && x.Op == y.Op && sameCondExpr(x.X, y.X, depth+1)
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
