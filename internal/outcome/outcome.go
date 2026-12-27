package outcome

import (
	"fmt"
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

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

	shapes   sync.Map               // *ssa.Function to *shape
	branches sync.Map               // *ssa.If to *branchInfo
	last     atomic.Pointer[memory] // of the last search; see memoryOf

	pure sync.Map // *ssa.Function to bool; see isPure

	routes routes   // see restricts
	ways   sync.Map // *ssa.BasicBlock to wayInto, for a search without conditions that are free
	doubts sync.Map // *ssa.BasicBlock to doubtOfBlock; see DoubtAt
}

// branchInfo has what is the same for each way to a branch, and what does not depend on the functions that can fail.
type branchInfo struct {
	first       int  // the step that starts an iteration, if isLoop is true
	isLoop      bool // see iterates
	stopsAt     int  // the step that always ends with a panic or with the end of the process, or -1
	alwaysAsked bool // each run of the function gets to the branch
	never       int  // the step that the package never takes, because its code settles the condition, or -1; see engine.Program.Settled
}

func (r *Results) branchOf(branch *ssa.If) *branchInfo {
	if known, ok := r.branches.Load(branch); ok {
		return known.(*branchInfo)
	}
	b := branch.Block()
	info := &branchInfo{stopsAt: -1, never: -1}
	if holds, ok := r.prog.Settled(branch.Cond); ok && holds {
		info.never = 1
	} else if ok {
		info.never = 0
	}
	info.first, info.isLoop = r.iterates(branch)
	if first, second := r.fails(b.Succs[0]), r.fails(b.Succs[1]); first != second {
		if second {
			info.stopsAt = 1
		} else {
			info.stopsAt = 0
		}
		info.alwaysAsked = !returnsWithout(b.Parent().Blocks[0], b)
	}
	r.branches.Store(branch, info)
	return info
}

// shape returns the shape of fn. r can be nil.
func (r *Results) shape(fn *ssa.Function) *shape {
	if r == nil {
		return shapeOf(fn)
	}
	known, ok := r.shapes.Load(fn)
	if !ok {
		known, _ = r.shapes.LoadOrStore(fn, shapeOf(fn))
	}
	return known.(*shape)
}

// Open is a step of a way that possibly no run takes: a branch that needs the result Holds, or a call that possibly does not return.
type Open struct {
	Branch *ssa.If
	Holds  bool
	Call   ssa.CallInstruction // nil for a branch
}

// kindOf returns who selects the step after the branch of block b on a way that knows d at the end of b. q is the question of the
// condition. For First, Loop, and Ends, first is the index of the first step. Without a draft, no earlier condition examined the values.
func (r *Results) kindOf(d *draft, branch *ssa.If, q question) (kind Kind, first int) {
	b := branch.Block()
	if i, ok := r.loopStep(branch); ok {
		if d != nil && !d.hasFreeSource(branch.Cond) {
			return Ends, i
		}
		return Loop, i
	}
	free := d == nil || d.isFree(q)
	if b.Succs[0].Comment == "rangeint.body" { // the condition before the first iteration of for range n
		if !free || d != nil && !d.hasFreeSource(branch.Cond) {
			return All, 0
		}
		return First, 0
	}
	if i, ok := r.failureStep(branch); ok {
		return First, i // the error is never nil in any run
	}
	if d != nil {
		if holds, ok := d.usualStatus(q); ok && free {
			if holds {
				return First, 0
			}
			return First, 1
		}
	}
	if free && (r.outside(branch.Cond, b) || d != nil && d.isOutside(q)) {
		return Any, 0
	}
	// A function that always panics, or that always ends the process, has no use. Thus the other step is possible, if each run of the
	// function gets to the condition. After a failure, a condition can know about the failure.
	if info := r.branchOf(branch); info.stopsAt >= 0 && info.alwaysAsked && (d == nil || !d.isExamined(d.term(branch.Cond), true)) {
		return First, 1 - info.stopsAt
	}
	if i, ok := r.successStep(branch); ok && free {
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
	return r.search(Way{Start: After(from), Stop: stop, Blocked: blocked}, end)
}

// WayTo is WayToReturn for a run that gets from the instruction from to the instruction to of the same function. If from is
// nil, the run starts with the function. A run that gets to from has the results of the conditions around it. free is true
// for a branch that has the result that the way needs in some run. stop and free can be nil.
func (r *Results) WayTo(from, to ssa.Instruction, stop func(ssa.Instruction) bool, free func(branch *ssa.If, holds bool) bool) (open *Open, found bool) {
	w := Way{Stop: stop, Free: free, Start: Place{to.Parent().Blocks[0], 0}}
	if from != nil {
		w.Start = After(from)
	}
	return r.search(w, func(instr ssa.Instruction) bool { return instr == to })
}

// WayInto is WayTo for a run of the function of instr from its start, where instr is no return statement. The code of instr has a use, so a
// call before it returns in some run. But found is false if the package gives a condition around instr always the other result, see
// engine.Program.Settled: then, instr is dead code. The other searches do not know this. free can be nil.
func (r *Results) WayInto(instr ssa.Instruction, free func(branch *ssa.If, holds bool) bool) (open *Open, found bool) {
	b := instr.Block()
	if free == nil { // the answer is the same for each instruction of the block
		if known, ok := r.ways.Load(b); ok {
			way := known.(wayInto)
			return way.open, way.found
		}
		defer func() { r.ways.Store(b, wayInto{open, found}) }()
		instr = b.Instrs[0]
	}
	w := Way{Free: free, Start: Place{b.Parent().Blocks[0], 0}, into: b}
	return r.search(w, func(other ssa.Instruction) bool { return other == instr })
}

// wayInto is an answer of WayInto.
type wayInto struct {
	open  *Open
	found bool
}

// search looks for a run of w that gets to an instruction for which end is true.
func (r *Results) search(w Way, end func(ssa.Instruction) bool) (open *Open, found bool) {
	steps := Steps[struct{}]{Visit: func(instr ssa.Instruction, at struct{}) (struct{}, Verdict) {
		switch {
		case end(instr):
			return at, Occurs
		case w.Stop != nil && w.Stop(instr):
			return at, Prevented
		}
		return at, Continues
	}}
	w.leads = leading(w.Start.Block.Parent(), func(b *ssa.BasicBlock) bool { return slices.ContainsFunc(b.Instrs, end) })
	// If a run gets to an end for each result of the conditions, or for none, it is not necessary to know about the conditions.
	blind := w
	blind.blind, blind.Free = true, nil
	if way := Walk(r, blind, struct{}{}, steps); way == nil || way.Open == nil {
		return nil, way != nil
	}
	way := Walk(r, w, struct{}{}, steps)
	if way == nil {
		return nil, false
	}
	return way.Open, true
}

// usualStatus returns the only answer to the question q for a usual status, if q is about the status of a response. A server can also send
// a different status, such as 101, thus the other answer is possible. But a way with it has no proof.
func (d *draft) usualStatus(q question) (holds, ok bool) {
	if q.ask != asksNumber || d.terms[q.about].key.op != opStatus {
		return false, false
	}
	usual := d.numbers(q.about).and(numbers{{200, 999}})
	in, out := len(usual.and(q.nums)) > 0, len(usual.and(q.nums.others())) > 0
	return in != q.inverse, in != out
}

// isOutside reports whether something outside of the program decides the question q, so that each answer is possible.
func (d *draft) isOutside(q question) bool {
	if d.isAboutRequest(q) {
		return true
	}
	key := d.terms[q.about].key
	switch key.op {
	case opIs, opEqual:
		return d.isOpenError(key.a, errorTest{op: token.EQL, finding: d.errorName(key.b), exact: key.op == opEqual})
	case opKind:
		return d.isOpenError(key.a, errorTest{op: token.EQL, name: key.s})
	case opStatus:
		result, ok := d.terms[key.a].key.v.(*ssa.Extract)
		return ok && isCall(result.Tuple)
	case opValue, opContent:
		if result, ok := key.v.(*ssa.Extract); ok && result.Index == 0 && q.ask == asksNumber {
			_, ok := result.Tuple.(*ssa.Select)
			return ok
		}
		return q.ask == asksNil && d.isOpenError(q.about, errorTest{op: token.EQL, isNil: true})
	}
	return false
}

// isOpenError reports whether something outside of the program decides the result of the test for the error t.
func (d *draft) isOpenError(t int, test errorTest) bool {
	if key := d.terms[t].key; key.op == opValue && isError(key.v.Type()) {
		test.err = key.v
		return d.outcomes.isOpen(test)
	}
	return test.isNil && d.get(t).outside
}

// errorName returns the name of the error in the package variable t, as errorName does, or "".
func (d *draft) errorName(t int) string {
	key := d.terms[t].key
	if global, ok := key.v.(*ssa.Global); ok && key.op == opError {
		return errorName(global)
	}
	if key.op != opError {
		return ""
	}
	dot := strings.LastIndex(key.s, ".")
	return errorNameIn(key.s[:dot], key.s[dot+1:])
}

func isCall(v ssa.Value) bool {
	_, ok := v.(*ssa.Call)
	return ok
}

// hasFreeSource reports whether no earlier condition examined the values that decide if a loop with the condition cond has an
// iteration. The counter of the loop does not decide this.
func (d *draft) hasFreeSource(cond ssa.Value) bool {
	return !slices.ContainsFunc(leavesOf(cond), func(leaf ssa.Value) bool {
		switch x := leaf.(type) {
		case *ssa.Phi:
			if isChanged(x) {
				return false
			}
		case *ssa.BinOp:
			return false
		}
		f, _ := d.facts.get(d.term(leaf))
		return f.marked
	})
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

func isReturn(instr ssa.Instruction) bool {
	_, ok := instr.(*ssa.Return)
	return ok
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

// DoubtAt returns the assumption with which a run of the function of instr gets to instr, or "" if one surely does. found is false if no run
// does: then, instr is dead code.
func (r *Results) DoubtAt(instr ssa.Instruction) (doubt string, found bool) {
	d := r.doubtOf(instr.Block())
	return d.text, d.found
}

func (r *Results) doubtOf(b *ssa.BasicBlock) doubtOfBlock {
	if b.Index == 0 {
		return doubtOfBlock{found: true}
	}
	if known, ok := r.doubts.Load(b); ok {
		return known.(doubtOfBlock)
	}
	// Each run to the block also gets to the block that dominates it.
	var d doubtOfBlock
	if around := b.Idom(); around != nil {
		d = r.doubtOf(around)
	}
	if d == (doubtOfBlock{found: true}) || b.Idom() == nil {
		var open *Open
		if open, d.found = r.WayInto(b.Instrs[0], nil); open != nil {
			d.text = Doubt(r.pass.Fset, open)
		}
	}
	r.doubts.Store(b, d)
	return d
}

type doubtOfBlock struct {
	text  string
	found bool
}

// loopStep is iterates with a memory. r can be nil.
func (r *Results) loopStep(branch *ssa.If) (iteration int, ok bool) {
	if r == nil {
		return 0, false
	}
	info := r.branchOf(branch)
	return info.first, info.isLoop
}

// iterates reports whether branch asks for the next iteration of a loop, and which step starts it. The question is one
// for an element, or one about a counter.
func (r *Results) iterates(branch *ssa.If) (iteration int, ok bool) {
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
		return (isStatus(x.X) && isConst(x.Y) || isStatus(x.Y) && isConst(x.X)) && !r.shape(x.Parent()).setsStatus
	}
	return false
}

// selectable reports whether the case of sel with the index can run: see neverReady.
func selectable(sel *ssa.Select, index ssa.Value) bool {
	i, ok := index.(*ssa.Const)
	return ok && i.Int64() >= 0 && i.Int64() < int64(len(sel.States)) && !neverReady(sel.States[i.Int64()])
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
