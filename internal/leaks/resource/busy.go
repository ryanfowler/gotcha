package resource

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A loop that only looks if something occurred uses a complete CPU until it occurs:
//
//	for {
//		select {
//		case <-done:
//			return
//		default:
//		}
//	}
//
// An iteration that does nothing leads to the same iteration again, until a different
// goroutine changes something. The loop thus waits, but it does not sleep.

// CheckBusyWaits reports the loops that wait for a different goroutine without a pause.
func CheckBusyWaits(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) || !slices.ContainsFunc(b.Preds, b.Dominates) {
				continue
			}
			if idle, ok := idleIteration(b); ok {
				reportBusyWait(c, fn, idle)
			}
		}
		checkEmptyLoops(c, fn)
	}
}

// idle is an iteration of a loop that has no effect.
type idle struct {
	pos    token.Pos
	choice *ssa.Select // the select statement with a default case, or nil
	lock   bool        // the iteration takes a lock
}

// idleIteration returns the iteration of the loop with the header hdr in which no case of a
// select statement is ready. It reports false if hdr has no loop, or if a part of this
// iteration has an effect, can wait, or gives a variable of the loop a new value.
func idleIteration(hdr *ssa.BasicBlock) (idle, bool) {
	body, _ := engine.NaturalLoop(hdr)
	reached := blocksIfIdle(hdr, body)
	var out idle
	again, unlocks := false, false
	seen := map[*ssa.BasicBlock]bool{hdr: true}
	for queue := []*ssa.BasicBlock{hdr}; len(queue) > 0; queue = queue[1:] {
		b := queue[0]
		for _, instr := range b.Instrs {
			if !isInert(instr) {
				return idle{}, false
			}
			if sel, ok := instr.(*ssa.Select); ok {
				out.choice = sel
			}
			if call, ok := instr.(*ssa.Call); ok && isMutexCall(call) {
				if strings.HasSuffix(engine.CalleeOf(&call.Call).Name(), "Unlock") {
					unlocks = true
				} else {
					out.lock = true
				}
			}
			if pos := instr.Pos(); pos.IsValid() && (!out.pos.IsValid() || pos < out.pos) {
				out.pos = pos
			}
		}
		for i, succ := range b.Succs {
			switch {
			case engine.SelectedCase(b, succ) != nil || !body[succ] || neverTaken(b, i, reached):
			case succ == hdr:
				again = true
				if changesVariable(b, hdr) {
					return idle{}, false
				}
			case !seen[succ]:
				seen[succ] = true
				queue = append(queue, succ)
			}
		}
	}
	if out.choice != nil {
		if emptiesChannel(out.choice, body) || makesSpace(body) {
			return idle{}, false
		}
		out.pos = out.choice.Pos()
	}
	// The second iteration waits for a lock that the first one does not release.
	return out, again && out.lock == unlocks && out.pos.IsValid()
}

// emptiesChannel reports whether the loop examines the length of a channel from which choice receives. The loop
// then takes the values that the channel has, and does not wait for a new one:
//
//	for len(ch) > 0 {
//		select {
//		case v := <-ch:
//			use(v)
//		default: // a different goroutine took the value
//		}
//	}
func emptiesChannel(choice *ssa.Select, body map[*ssa.BasicBlock]bool) bool {
	return slices.ContainsFunc(choice.States, func(state *ssa.SelectState) bool {
		if state.Dir != types.RecvOnly {
			return false
		}
		for b := range body {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok && inspect.IsBuiltin(&call.Call, "len") && sameChannel(call.Call.Args[0], state.Chan) {
					return true
				}
			}
		}
		return false
	})
}

// makesSpace reports whether the loop sends to a channel, and also takes values from the same channel. The next
// iteration then usually succeeds, because the loop removed the old value or a different goroutine did:
//
//	for {
//		select {
//		case latest <- v:
//			return
//		default:
//			select {
//			case <-latest:
//			default:
//			}
//		}
//	}
func makesSpace(body map[*ssa.BasicBlock]bool) bool {
	var states []*ssa.SelectState
	for b := range body {
		for _, instr := range b.Instrs {
			if sel, ok := instr.(*ssa.Select); ok {
				states = append(states, sel.States...)
			}
		}
	}
	return slices.ContainsFunc(states, func(send *ssa.SelectState) bool {
		return send.Dir == types.SendOnly && slices.ContainsFunc(states, func(receive *ssa.SelectState) bool {
			return receive.Dir == types.RecvOnly && sameChannel(send.Chan, receive.Chan)
		})
	})
}

// blocksIfIdle returns the blocks of the loop that one iteration can run if no case of a select
// statement is ready.
func blocksIfIdle(hdr *ssa.BasicBlock, body map[*ssa.BasicBlock]bool) map[*ssa.BasicBlock]bool {
	reached := map[*ssa.BasicBlock]bool{hdr: true}
	for queue := []*ssa.BasicBlock{hdr}; len(queue) > 0; queue = queue[1:] {
		for _, succ := range queue[0].Succs {
			if body[succ] && !reached[succ] && engine.SelectedCase(queue[0], succ) == nil {
				reached[succ] = true
				queue = append(queue, succ)
			}
		}
	}
	return reached
}

// neverTaken reports whether the condition at the end of block b excludes the successor i in an
// iteration that runs only the blocks in reached. Generated lexers have a statement
// if false { goto label } for each label. A loop can also use a variable to see that no case was
// ready, as in if !progress { return }.
func neverTaken(b *ssa.BasicBlock, i int, reached map[*ssa.BasicBlock]bool) bool {
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok {
		return false
	}
	if changed, ok := seesChange(branch.Cond); ok {
		return changed == (i == 0)
	}
	value, known := constantIn(branch.Cond, reached, 0)
	return known && value == (i == 1)
}

// seesChange reports whether cond compares two reads of one variable. They differ only if a different goroutine
// changed the variable between them, so the loop does not wait: it starts again because there is a new value. changed is the
// result of cond after such a change.
//
//	for {
//		s.mu.RLock()
//		old := s.current
//		s.mu.RUnlock()
//		s.mu.Lock()
//		if s.current != old {
//			s.mu.Unlock()
//			continue
//		}
func seesChange(cond ssa.Value) (changed, ok bool) {
	op, ok := cond.(*ssa.BinOp)
	if !ok || op.Op != token.EQL && op.Op != token.NEQ || op.X == op.Y || !sameRead(op.X, op.Y) {
		return false, false
	}
	return op.Op == token.NEQ, true
}

// sameRead reports whether a and b read the same variable, or the same element of one map.
func sameRead(a, b ssa.Value) bool {
	x, ok := a.(*ssa.Lookup)
	y, also := b.(*ssa.Lookup)
	if ok && also {
		return !x.CommaOk && !y.CommaOk && engine.SameAddress(x.X, y.X) && (inspect.SameOrigin(x.Index, y.Index) || engine.SameAddress(x.Index, y.Index))
	}
	_, ok = a.(*ssa.UnOp)
	return ok && engine.SameAddress(a, b)
}

// maxPhiDepth is the number of phis that constantIn follows.
const maxPhiDepth = 8

// constantIn returns the value of the bool v, if it is the same constant on each path that runs
// only the blocks in reached.
func constantIn(v ssa.Value, reached map[*ssa.BasicBlock]bool, depth int) (value, known bool) {
	switch x := v.(type) {
	case *ssa.Const:
		return constant.BoolVal(x.Value), true
	case *ssa.UnOp:
		if x.Op == token.NOT {
			value, known = constantIn(x.X, reached, depth)
			return !value, known
		}
	case *ssa.Phi:
		if depth == maxPhiDepth {
			return false, false
		}
		for i, edge := range x.Edges {
			if pred := x.Block().Preds[i]; !reached[pred] || engine.SelectedCase(pred, x.Block()) != nil {
				continue
			}
			next, ok := constantIn(edge, reached, depth+1)
			if !ok || known && next != value {
				return false, false
			}
			value, known = next, true
		}
	}
	return value, known
}

// changesVariable reports whether a variable of the loop with the header hdr can have a new
// value after the block from.
func changesVariable(from, hdr *ssa.BasicBlock) bool {
	i := slices.Index(hdr.Preds, from)
	return slices.ContainsFunc(hdr.Instrs, func(instr ssa.Instruction) bool {
		phi, ok := instr.(*ssa.Phi)
		return ok && phi.Edges[i] != phi
	})
}

// isInert reports whether instr has no effect that a later iteration can see, and does not
// wait. The caller examines if an iteration releases its locks.
func isInert(instr ssa.Instruction) bool {
	switch x := instr.(type) {
	case *ssa.UnOp:
		return x.Op != token.ARROW
	case *ssa.Select:
		return !x.Blocking
	case *ssa.Call:
		if b, ok := x.Call.Value.(*ssa.Builtin); ok {
			return b.Name() == "len" || b.Name() == "cap"
		}
		callee := engine.CalleeOf(&x.Call)
		return isMutexCall(x) || callee != nil && (callee.Name() == "Done" || callee.Name() == "Err") && isContextType(callee.Signature().Recv())
	case *ssa.Phi, *ssa.BinOp, *ssa.If, *ssa.Jump, *ssa.Extract, *ssa.FieldAddr, *ssa.Field, *ssa.IndexAddr,
		*ssa.Index, *ssa.Lookup, *ssa.Convert, *ssa.ChangeType, *ssa.ChangeInterface, *ssa.MakeInterface,
		*ssa.TypeAssert, *ssa.Slice, *ssa.DebugRef:
		return true
	}
	return false
}

func isContextType(recv *types.Var) bool {
	return recv != nil && engine.TypeIs(recv.Type(), "context.Context")
}

func isMutexCall(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	return callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == "sync" &&
		slices.Contains([]string{"Lock", "Unlock", "RLock", "RUnlock"}, callee.Name())
}

// checkEmptyLoops reports a loop without a condition and without a body. The instructions of
// such a loop have no position. A function that has only this loop does not wait for other code: it
// uses the CPU on purpose, or the author did not complete it.
func checkEmptyLoops(c *inspect.Checker, fn *ssa.Function) {
	loops := 0
	for _, b := range fn.Blocks {
		if len(b.Instrs) == 1 && len(b.Succs) == 1 && b.Succs[0] == b && !inspect.UnreachableBlock(b) && !afterFault(b) {
			loops++
		}
	}
	syntax := c.Prog.SyntaxOf(fn)
	if syntax == nil || loops == 0 {
		return
	}
	if len(fn.Blocks) == 2 && len(fn.Blocks[0].Instrs) == 1 {
		return
	}
	info := c.Pass.TypesInfo
	var walk func(n ast.Node)
	walkStmts := func(stmts []ast.Stmt) {
		dead := false
		for _, stmt := range stmts {
			if dead {
				if !hasLabel(stmt) {
					continue
				}
				dead = false
			}
			walk(stmt)
			if loops == 0 {
				return
			}
			switch s := stmt.(type) {
			case *ast.ReturnStmt, *ast.BranchStmt:
				dead = true
			case *ast.ForStmt:
				if isEmptyLoop(info, s) {
					dead = true
				}
			}
		}
	}
	walk = func(n ast.Node) {
		if n == nil || loops == 0 {
			return
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			if n != syntax {
				return
			}
			if x.Body != nil {
				walkStmts(x.Body.List)
			}
		case *ast.FuncDecl:
			if x.Body != nil {
				walkStmts(x.Body.List)
			}
		case *ast.BlockStmt:
			walkStmts(x.List)
		case *ast.CaseClause:
			walkStmts(x.Body)
		case *ast.CommClause:
			walkStmts(x.Body)
		case *ast.IfStmt:
			val, isConst := constBoolExpr(info, x.Cond)
			if !isConst || val || hasLabel(x.Body) {
				walk(x.Body)
			}
			if x.Else != nil && (!isConst || !val || hasLabel(x.Else)) {
				walk(x.Else)
			}
		case *ast.ForStmt:
			if isEmptyLoop(info, x) {
				loops-- // go/ssa has no block for a loop that does not run
				reportBusyWait(c, fn, idle{pos: x.For})
				return
			}
			val, isConst := constBoolExpr(info, x.Cond)
			if !isConst || val || hasLabel(x.Body) {
				walk(x.Body)
			}
		case *ast.RangeStmt:
			walk(x.Body)
		case *ast.SwitchStmt:
			walk(x.Body)
		case *ast.TypeSwitchStmt:
			walk(x.Body)
		case *ast.SelectStmt:
			walk(x.Body)
		case *ast.LabeledStmt:
			walk(x.Stmt)
		}
	}
	walk(syntax)
}

func isEmptyLoop(info *types.Info, x *ast.ForStmt) bool {
	if x.Post != nil {
		return false
	}
	if x.Cond != nil {
		val, isConst := constBoolExpr(info, x.Cond)
		if !isConst || !val {
			return false
		}
	}
	return isEmptyLoopBody(x.Body)
}

func isEmptyLoopBody(body *ast.BlockStmt) bool {
	if body == nil {
		return true
	}
	for _, stmt := range body.List {
		switch s := stmt.(type) {
		case *ast.EmptyStmt:
			continue
		case *ast.BlockStmt:
			if !isEmptyLoopBody(s) {
				return false
			}
		case *ast.BranchStmt:
			return s.Tok == token.CONTINUE && s.Label == nil
		default:
			return false
		}
	}
	return true
}

func constBoolExpr(info *types.Info, expr ast.Expr) (val, ok bool) {
	if info == nil || expr == nil {
		return false, false
	}
	tv, found := info.Types[expr]
	if !found || tv.Value == nil || tv.Value.Kind() != constant.Bool {
		return false, false
	}
	return constant.BoolVal(tv.Value), true
}

func hasLabel(n ast.Node) bool {
	if n == nil {
		return false
	}
	found := false
	ast.Inspect(n, func(cur ast.Node) bool {
		if found {
			return false
		}
		switch cur.(type) {
		case *ast.FuncLit:
			return false
		case *ast.LabeledStmt:
			found = true
			return false
		}
		return true
	})
	return found
}

// afterFault reports whether the code uses memory through a constant nil pointer before
// the block b. Code does this to stop the program, and a loop then tells the compiler
// that the function does not return:
//
//	_ = *(*byte)(nil)
//	for {
//	}
func afterFault(b *ssa.BasicBlock) bool {
	for ; b != nil; b = b.Idom() {
		for _, instr := range b.Instrs {
			var addr ssa.Value
			switch x := instr.(type) {
			case *ssa.UnOp:
				if x.Op == token.MUL {
					addr = x.X
				}
			case *ssa.Store:
				addr = x.Addr
			}
			if null, ok := addr.(*ssa.Const); ok && null.IsNil() {
				return true
			}
		}
	}
	return false
}

func reportBusyWait(c *inspect.Checker, fn *ssa.Function, wait idle) {
	msg := "the loop does nothing in each iteration, and it does not pause; use a channel, a sync.Cond, or a sync.WaitGroup to wait"
	label := "the loop reads the same state again and again"
	switch {
	case wait.choice != nil && !wait.lock:
		msg = "if no case is ready, the loop runs the default case again and again, and does not pause; remove the default case, so that the select statement waits"
		label = "the default case returns at once"
	case wait.lock:
		msg = "the loop takes the lock again and again until the state changes, and it does not pause; use a sync.Cond or a channel to wait"
	}
	c.Emit(fn, report.RuleBusyWait, wait.pos, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the loop waits without a pause", msg,
		[]report.Evidence{{Pos: wait.pos, Label: label, Kind: report.StepConflict}})
}
