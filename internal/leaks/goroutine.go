package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkGoroutineLeaks reports goroutines that perform an unconditional
// blocking send on a local unbuffered channel while the spawning function
// can return without receiving from that channel (for example, on an early
// return or a select timeout / ctx.Done() branch).
func (c *checker) checkGoroutineLeaks() {
	for _, fn := range c.prog.Funcs {
		if len(fn.Blocks) == 0 || c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				mc, ok := instr.(*ssa.MakeChan)
				if !ok || !isUnbufferedChan(mc) {
					continue
				}
				c.checkUnbufferedChan(fn, mc)
			}
		}
	}
}

func isUnbufferedChan(mc *ssa.MakeChan) bool {
	if mc.Size == nil {
		return true
	}
	k, ok := mc.Size.(*ssa.Const)
	if !ok || k.Value == nil {
		return false
	}
	n, ok := constant.Int64Val(k.Value)
	return ok && n == 0
}

type localChanUsage struct {
	goInstr *ssa.Go
	goFn    *ssa.Function
	goChan  ssa.Value // the channel value inside goFn (FreeVar load or Parameter)
	recvOps []ssa.Instruction
	selects []chanSelectRecv
	escaped bool
	multiGo bool
}

type chanSelectRecv struct {
	sel     *ssa.Select
	caseIdx int // index in sel.States
}

func (c *checker) checkUnbufferedChan(fn *ssa.Function, mc *ssa.MakeChan) {
	u := inspectLocalChan(fn, mc)
	if u.escaped || u.multiGo || u.goInstr == nil || u.goFn == nil || u.goChan == nil {
		return
	}
	if unreachableBlock(u.goInstr.Block()) {
		return
	}
	// Skip fan-out loops (`for ... { go ... }` followed by `for ... { <-ch }`)
	// where the two loops have correlated iteration counts.
	noStop := func(ssa.Instruction) bool { return false }
	if engine.Reaches(u.goInstr, u.goInstr, noStop, nil) {
		return
	}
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
	// Skip correlated branches (`if async { go ... }; if async { <-ch }`)
	// where the same SSA condition controls both the go statement and a receive.
	if hasCorrelatedCondition(u.goInstr, u.recvOps, u.selects) {
		return
	}
	// Require an unconditional blocking *ssa.Send on u.goChan inside u.goFn
	// (dominating every normal Return of u.goFn) and verify u.goChan does not
	// escape or get received inside u.goFn.
	send := findUnconditionalChanSend(u.goFn, u.goChan)
	if send == nil {
		return
	}

	// Build stop predicate and blocked select edges for paths in fn that DO
	// receive from mc.
	stopInstrs := make(map[ssa.Instruction]bool, len(u.recvOps))
	for _, r := range u.recvOps {
		stopInstrs[r] = true
	}
	type edge struct{ from, to *ssa.BasicBlock }
	blockedEdges := make(map[edge]bool)
	for _, sr := range u.selects {
		if sr.sel.Blocking && len(sr.sel.States) == 1 {
			// Single-case blocking select unconditionally receives from mc.
			stopInstrs[sr.sel] = true
			continue
		}
		for _, e := range selectCaseEdges(sr.sel, sr.caseIdx) {
			blockedEdges[edge{e[0], e[1]}] = true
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
		return blockedEdges[edge{from, to}]
	}

	// Find a reachable Return in fn from u.goInstr that bypasses all receives.
	for _, b := range fn.Blocks {
		if unreachableBlock(b) {
			continue
		}
		for _, instr := range b.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok {
				continue
			}
			if !engine.Reaches(u.goInstr, ret, stop, blocked) {
				continue
			}
			retPos := ret.Pos()
			if !retPos.IsValid() {
				retPos = b.Instrs[len(b.Instrs)-1].Pos()
			}
			evidence := []report.Evidence{
				{Pos: mc.Pos(), Label: "unbuffered channel created here"},
				{Pos: u.goInstr.Pos(), Label: "goroutine started here"},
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
				c.at(u.goInstr.Pos()), c.at(mc.Pos()), c.at(retPos))
			if !retPos.IsValid() {
				msg = fmt.Sprintf("goroutine started at %s blocks forever sending on unbuffered channel created at %s if caller returns without receiving; buffer the channel or select on context cancellation",
					c.at(u.goInstr.Pos()), c.at(mc.Pos()))
			}
			c.emit(fn, report.RuleGoroutineLeak, send.Pos(), "goroutine-leak",
				"goroutine leaks on unbuffered channel send",
				msg,
				evidence)
			return
		}
	}
}

// inspectLocalChan verifies that mc is used only inside fn and at most one
// spawned goroutine (either captured via MakeClosure or passed directly as a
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
				if u.goInstr != nil {
					u.multiGo = true
					continue
				}
				u.goInstr = x
				u.goFn = callee
				u.goChan = callee.Params[argIdx]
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
			if u.goInstr != nil {
				u.multiGo = true
				continue
			}
			u.goInstr = goInstr
			u.goFn = clFn
			u.goChan = clFn.FreeVars[fvIdx]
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

// findUnconditionalChanSend verifies that ch does not escape or get received
// inside goFn (permitting only Send, FreeVar loads, ChangeType, close, and
// DebugRef) and returns a blocking *ssa.Send on ch that dominates every normal
// *ssa.Return of goFn.
func findUnconditionalChanSend(goFn *ssa.Function, ch ssa.Value) *ssa.Send {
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
					return nil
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
				return nil
			case *ssa.ChangeType:
				if x.X == cur && x.Parent() == goFn {
					if !seen[x] {
						seen[x] = true
						chVals[x] = true
						queue = append(queue, x)
					}
					continue
				}
				return nil
			case *ssa.Call:
				// Permit close(ch) after send, but reject any other call.
				if b, ok := x.Call.Value.(*ssa.Builtin); ok && b.Name() == "close" &&
					len(x.Call.Args) == 1 && x.Call.Args[0] == cur && x.Parent() == goFn {
					continue
				}
				return nil
			default:
				// Reject MakeClosure (nested goroutine), Go, Store, Select,
				// UnOp(ARROW), Return, etc.
				return nil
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
		return nil
	}
	for _, s := range sends {
		ok := true
		for _, ret := range rets {
			if !engine.Dominates(s, ret) {
				ok = false
				break
			}
		}
		if ok {
			return s
		}
	}
	return nil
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
