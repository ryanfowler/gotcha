package outcome

import (
	"fmt"
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
)

// Analyzer finds the functions that can fail for a reason outside of the program, and exports a fact for each of them.
// Its result is a *Results.
var Analyzer = &analysis.Analyzer{
	Name:       "gotchaoutcomes",
	Doc:        "finds the functions that can fail for a reason outside of the program, and those that possibly do not return",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.CanFail), new(facts.AlwaysFails), new(facts.GivesErrors), new(facts.MayStop)},
	ResultType: reflect.TypeFor[*Results](),
	Run: func(pass *analysis.Pass) (any, error) {
		r := &Results{pass: pass, prog: pass.ResultOf[engine.Analyzer].(*engine.Program)}
		r.failures.examine(r)
		r.examineStops()
		for fn, stop := range r.stops {
			if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj && obj.Pkg() == pass.Pkg {
				pass.ExportObjectFact(obj, stop)
			}
		}
		r.failures.export(pass)
		return r, nil
	},
}

// Results answers questions about the branches of the functions of a package. Several goroutines can use it at the same
// time.
type Results struct {
	pass     *analysis.Pass
	prog     *engine.Program
	failures failures // complete after the run of the analyzer
	stops    map[*ssa.Function]*facts.MayStop
}

// Open is a step of a way that possibly no run takes: a branch that needs the result Holds, or a call that possibly does not return.
type Open struct {
	Branch *ssa.If
	Holds  bool
	Call   ssa.CallInstruction // nil for a branch
}

// Step returns who selects the step after block b. For First and Loop, first is the index of the first step.
func (r *Results) Step(b *ssa.BasicBlock) (kind Kind, first int) {
	branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
	if !ok || len(b.Succs) < 2 || b.Succs[0] == b.Succs[1] {
		return Any, 0
	}
	if i, ok := r.loopStep(branch); ok {
		return Loop, i
	}
	if b.Succs[0].Comment == "rangeint.body" {
		return First, 0 // the condition before the first iteration of for range n
	}
	if i, ok := r.failureStep(branch); ok {
		return First, i // the error is never nil
	}
	// A function that always panics, or that always ends the process, has no use. Thus the other step is possible.
	if r.outside(branch.Cond, b) || r.fails(b.Succs[0]) || r.fails(b.Succs[1]) {
		return Any, 0
	}
	if i, ok := r.successStep(branch); ok {
		return First, i
	}
	return All, 0
}

// WayToReturn looks for a run that gets from the instruction after from to a return statement, and that runs no instruction for
// which stop is true and takes no step for which blocked is true. blocked can be nil. open is nil if such a run surely exists. Otherwise it is a
// step that possibly prevents this. found is false if there is no way.
func (r *Results) WayToReturn(from ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (open *Open, found bool) {
	return r.wayPast(from, isReturn, stop, blocked)
}

// WayPast is WayToReturn for a run that gets from the instruction from to the instruction to of the same function.
func (r *Results) WayPast(from, to ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (open *Open, found bool) {
	return r.wayPast(from, func(instr ssa.Instruction) bool { return instr == to }, stop, blocked)
}

// GetsToOne reports whether a run surely gets from the instruction from to one of the instructions ends of the same function, and
// runs no instruction for which stop is true. The conditions of the way can select which one.
func (r *Results) GetsToOne(from ssa.Instruction, ends []ssa.Instruction, stop func(ssa.Instruction) bool) bool {
	open, found := r.wayPast(from, func(instr ssa.Instruction) bool { return slices.Contains(ends, instr) }, stop, nil)
	return found && open == nil
}

func (r *Results) wayPast(from ssa.Instruction, end, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (open *Open, found bool) {
	w := r.after(from)
	w.end, w.stop = end, stop
	if known := w.blocked; blocked != nil {
		w.blocked = func(from, to *ssa.BasicBlock) bool { return known(from, to) || blocked(from, to) }
	}
	return r.find(w, from)
}

// WayTo is WayToReturn for a run that gets from the instruction from to the instruction to of the same function. If from is
// nil, the run starts with the function. A run that gets to from has the results of the conditions around it. free is true
// for a branch that has the result that the way needs in some run. stop and free can be nil.
func (r *Results) WayTo(from, to ssa.Instruction, stop func(ssa.Instruction) bool, free func(branch *ssa.If, holds bool) bool) (open *Open, found bool) {
	var w way
	if from != nil {
		w = r.after(from)
	}
	w.end, w.stop, w.free = func(instr ssa.Instruction) bool { return instr == to }, stop, free
	if from == nil {
		return r.search(w, to.Parent().Blocks[0], 0)
	}
	return r.find(w, from)
}

// Fails reports whether the instruction runs only after a result of a call that something outside of the program decides, such as
// the error of a query. The nearest condition around the instruction tells this.
func (r *Results) Fails(instr ssa.Instruction) bool {
	for b := instr.Block(); len(b.Preds) == 1; b = b.Preds[0] {
		from := b.Preds[0]
		if branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If); ok {
			return r.outside(branch.Cond, from)
		}
	}
	return false
}

// after returns a way that takes no step against the conditions around the instruction from.
func (r *Results) after(from ssa.Instruction) way {
	var known []Condition
	engine.Conditions(from, func(branch *ssa.If, holds bool) {
		if r.oneValue(branch.Cond) {
			known = append(known, Condition{branch.Cond, holds})
		}
	})
	return way{blocked: func(from, to *ssa.BasicBlock) bool {
		branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
		return ok && slices.ContainsFunc(known, func(k Condition) bool {
			return r.implies(k, Condition{branch.Cond, from.Succs[0] != to})
		})
	}}
}

func isReturn(instr ssa.Instruction) bool {
	_, ok := instr.(*ssa.Return)
	return ok
}

// way describes the runs that search looks for. Only end is necessary.
type way struct {
	end     func(ssa.Instruction) bool
	stop    func(ssa.Instruction) bool
	blocked func(from, to *ssa.BasicBlock) bool
	free    func(branch *ssa.If, holds bool) bool
}

// find looks for a run of w that starts after the instruction from.
func (r *Results) find(w way, from ssa.Instruction) (open *Open, found bool) {
	return r.search(w, from.Block(), slices.Index(from.Block().Instrs, from)+1)
}

// search is find for a run that starts with the instruction index of block.
func (r *Results) search(w way, block *ssa.BasicBlock, index int) (open *Open, found bool) {
	type place struct {
		block *ssa.BasicBlock
		index int // of the first instruction
	}
	start := place{block, index}
	stops := r.StopsAfter(block)
	nodes := make(map[place]*Node[place])
	parent := make(map[place]place)
	var ends []place
	work := []place{start}
next:
	for len(work) > 0 {
		p := work[0]
		work = work[1:]
		if nodes[p] != nil {
			continue
		}
		at := &Node[place]{}
		nodes[p] = at
		for i, instr := range p.block.Instrs[p.index:] {
			if w.end(instr) {
				at.End = true
				ends = append(ends, p)
				continue next
			}
			if w.stop != nil && w.stop(instr) {
				continue next
			}
			if stops(instr) {
				after := place{p.block, p.index + i + 1}
				at.Kind = All
				at.Next = []place{{}, after} // the first one leads to no end
				if _, seen := parent[after]; !seen {
					parent[after] = p
					work = append(work, after)
				}
				continue next
			}
		}
		var first int
		at.Kind, first = r.Step(p.block)
		if branch, ok := p.block.Instrs[len(p.block.Instrs)-1].(*ssa.If); ok && w.free != nil && at.Kind != Any {
			if w.free(branch, true) {
				at.Kind, first = First, 0
			} else if w.free(branch, false) {
				at.Kind, first = First, 1
			}
		}
		for i, succ := range p.block.Succs {
			if w.blocked != nil && w.blocked(p.block, succ) || engine.NeverTaken(p.block, i) {
				continue
			}
			next := place{succ, 0}
			at.Add(next, i == first)
			if _, seen := parent[next]; !seen && next != start {
				parent[next] = p
				work = append(work, next)
			}
		}
	}
	if len(ends) == 0 {
		return nil, false
	}
	sure := Sure(nodes)
	if sure[start] {
		return nil, true
	}
	// From the last step that is not sure, the rest of the way is sure. Thus this step decides.
	for p := ends[0]; p != start && open == nil; p = parent[p] {
		before := parent[p]
		if p.index > 0 {
			open = &Open{Call: p.block.Instrs[p.index-1].(ssa.CallInstruction)}
		} else if branch, ok := before.block.Instrs[len(before.block.Instrs)-1].(*ssa.If); ok && nodes[before].Kind != Any && !sure[before] {
			open = &Open{Branch: branch, Holds: before.block.Succs[0] == p.block}
		}
	}
	return open, true
}

// Doubt returns the assumption of a finding that needs the step open.
func Doubt(fset *token.FileSet, open *Open) string {
	if open.Call != nil {
		p := fset.Position(open.Call.Pos())
		return fmt.Sprintf("The call at %s:%d returns at this time, and does not end the program.", filepath.Base(p.Filename), p.Line)
	}
	cond, holds := engine.PeelNot(open.Branch.Cond, open.Holds)
	if parameter, ok := cond.(*ssa.Parameter); ok {
		return fmt.Sprintf("The argument %s can be %t at this time.", parameter.Name(), holds)
	}
	pos := cond.Pos()
	if !pos.IsValid() {
		pos = engine.PosOf(open.Branch)
	}
	p := fset.Position(pos)
	return fmt.Sprintf("The condition at %s:%d can be %t at this time.", filepath.Base(p.Filename), p.Line, holds)
}

// loopStep reports whether branch asks for the next iteration of a loop, and which step starts it. The question is one
// for an element, or one about a counter.
func (r *Results) loopStep(branch *ssa.If) (iteration int, ok bool) {
	b := branch.Block()
	if !r.prog.LoopBlocks(b.Parent())[b] {
		return 0, false
	}
	first, second := leadsTo(b.Succs[0], b), leadsTo(b.Succs[1], b)
	if first == second {
		return 0, false
	}
	if second {
		iteration = 1
	}
	cond, _ := engine.PeelNot(branch.Cond, true)
	switch x := cond.(type) {
	case *ssa.Extract:
		switch tuple := x.Tuple.(type) {
		case *ssa.Next:
			return iteration, true
		case *ssa.UnOp:
			return iteration, startsLoop(b) && tuple.Op == token.ARROW
		}
	case *ssa.BinOp:
		return iteration, iteration == 0 && countsUp(x, b.Succs[0]) || startsLoop(b) && (r.isCounter(x.X, b) || r.isCounter(x.Y, b))
	case *ssa.Call:
		// A method such as Next of sql.Rows, or Scan of bufio.Scanner.
		args := len(x.Call.Args)
		if x.Call.IsInvoke() {
			args++
		}
		return iteration, startsLoop(b) && x.Call.Signature().Recv() != nil && args == 1
	}
	return 0, false
}

// startsLoop reports whether block b asks for each iteration of a loop statement. A condition in an iteration can also end
// the loop, but possibly it never does:
//
//	for i := range 3 {
//		if i == 5 {
//			return
//		}
//	}
func startsLoop(b *ssa.BasicBlock) bool { return strings.HasSuffix(b.Comment, ".loop") }

// isCounter reports whether v is a number that each iteration of the loop with the first block b changes.
func (r *Results) isCounter(v ssa.Value, b *ssa.BasicBlock) bool {
	if sum, ok := v.(*ssa.BinOp); ok && (sum.Op == token.ADD || sum.Op == token.SUB) {
		v = sum.X
	}
	phi, ok := v.(*ssa.Phi)
	return ok && phi.Block() == b && isChanged(phi)
}

// isChanged reports whether an iteration adds a number to phi, or subtracts one.
func isChanged(phi *ssa.Phi) bool {
	basic, ok := phi.Type().Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsInteger != 0 && slices.ContainsFunc(phi.Edges, func(edge ssa.Value) bool {
		change, ok := edge.(*ssa.BinOp)
		return ok && change.X == phi && (change.Op == token.ADD || change.Op == token.SUB)
	})
}

// countsUp reports whether test is the condition at the end of an iteration of a loop such as for range n. next is the
// first block of the next iteration.
func countsUp(test *ssa.BinOp, next *ssa.BasicBlock) bool {
	sum, ok := test.X.(*ssa.BinOp)
	if !ok || test.Op != token.LSS || sum.Op != token.ADD {
		return false
	}
	phi, ok := sum.X.(*ssa.Phi)
	return ok && phi.Block() == next && isChanged(phi)
}

// fails reports whether each path from b ends with a panic or with the end of the process. The code of an endless loop does
// not fail.
func (r *Results) fails(b *ssa.BasicBlock) bool {
	loops := r.prog.LoopBlocks(b.Parent())
	return !reaches(b, func(b *ssa.BasicBlock) bool { return loops[b] || isReturn(b.Instrs[len(b.Instrs)-1]) })
}

func leadsTo(from, to *ssa.BasicBlock) bool {
	return reaches(from, func(b *ssa.BasicBlock) bool { return b == to })
}

func reaches(from *ssa.BasicBlock, found func(*ssa.BasicBlock) bool) bool {
	seen := make(map[*ssa.BasicBlock]bool)
	work := []*ssa.BasicBlock{from}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if found(b) {
			return true
		}
		if !seen[b] {
			seen[b] = true
			work = append(work, b.Succs...)
		}
	}
	return false
}

// outside reports whether something outside of the program decides the condition cond of block b, so that each result is
// possible.
func (r *Results) outside(cond ssa.Value, b *ssa.BasicBlock) bool {
	cond, _ = engine.PeelNot(cond, true)
	if test, ok := errorTestOf(cond); ok {
		return r.isOpen(test)
	}
	switch x := cond.(type) {
	case *ssa.BinOp:
		if index, ok := x.X.(*ssa.Extract); ok && index.Index == 0 {
			if sel, ok := index.Tuple.(*ssa.Select); ok {
				return selectable(sel, x.Y)
			}
		}
		return isStatus(x.X) && isConst(x.Y) || isStatus(x.Y) && isConst(x.X)
	}
	return false
}

// selectable reports whether the case of sel with the index can run: its channel is not always nil.
func selectable(sel *ssa.Select, index ssa.Value) bool {
	i, ok := index.(*ssa.Const)
	return ok && i.Int64() >= 0 && i.Int64() < int64(len(sel.States)) && !engine.IsNilConst(sel.States[i.Int64()].Chan)
}

func isConst(v ssa.Value) bool {
	_, ok := v.(*ssa.Const)
	return ok
}

// isStatus reports whether v is the status of the response to an HTTP request that the function sends, or its class, as
// in resp.StatusCode/100. The server selects it.
func isStatus(v ssa.Value) bool {
	if div, ok := v.(*ssa.BinOp); ok && div.Op == token.QUO && isConst(div.Y) {
		v = div.X
	}
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	field, ok := load.X.(*ssa.FieldAddr)
	if !ok || types.TypeString(field.X.Type(), nil) != "*net/http.Response" {
		return false
	}
	variable, ok := engine.FieldVar(field)
	resp := field.X
	if load, isLoad := resp.(*ssa.UnOp); isLoad && load.Op == token.MUL {
		if only, isOne := engine.SoleValue(load.X); isOne {
			resp = only // a function literal captures the variable of the response
		}
	}
	_, sent := resp.(*ssa.Extract)
	return ok && sent && variable.Name() == "StatusCode"
}

// valuesOf returns the values that the code assigns to a variable, also in function literals. known is false if other code
// can get the address of the variable.
func valuesOf(variable ssa.Value) (values []ssa.Value, known bool) {
	known = true
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.Store:
			if x.Addr != variable {
				known = false
				continue
			}
			values = append(values, x.Val)
		case *ssa.MakeClosure:
			fn := x.Fn.(*ssa.Function)
			for i, binding := range x.Bindings {
				if binding == variable {
					more, ok := valuesOf(fn.FreeVars[i])
					values, known = append(values, more...), known && ok
				}
			}
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			known = false
		}
	}
	return values, known
}

func isError(t types.Type) bool { return types.Identical(t, types.Universe.Lookup("error").Type()) }
