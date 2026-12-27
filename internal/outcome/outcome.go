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
	FactTypes:  []analysis.Fact{new(facts.CanFail), new(facts.MayStop)},
	ResultType: reflect.TypeFor[*Results](),
	Run: func(pass *analysis.Pass) (any, error) {
		r := &Results{pass: pass, prog: pass.ResultOf[engine.Analyzer].(*engine.Program), canFail: make(map[*ssa.Function]bool)}
		r.examine()
		r.examineStops()
		for fn, stop := range r.stops {
			if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj && obj.Pkg() == pass.Pkg {
				pass.ExportObjectFact(obj, stop)
			}
		}
		for fn, can := range r.canFail {
			if obj, ok := fn.Object().(*types.Func); can && ok && obj.Origin() == obj && obj.Pkg() == pass.Pkg {
				pass.ExportObjectFact(obj, new(facts.CanFail))
			}
		}
		return r, nil
	},
}

// Results answers questions about the branches of the functions of a package. Several goroutines can use it at the same
// time.
type Results struct {
	pass    *analysis.Pass
	prog    *engine.Program
	canFail map[*ssa.Function]bool // complete after the run of the analyzer
	stops   map[*ssa.Function]*facts.MayStop

	shapes   sync.Map               // *ssa.Function to *shape
	branches sync.Map               // *ssa.If to *branchInfo
	last     atomic.Pointer[memory] // of the last search; see memoryOf

	pure sync.Map // *ssa.Function to bool; see isPure
}

// branchInfo has what is the same for each way to a branch.
type branchInfo struct {
	first       int  // the step that starts an iteration, if isLoop is true
	isLoop      bool // see iterates
	outside     bool // see outside
	stopsAt     int  // the step that always ends with a panic or with the end of the process, or -1
	alwaysAsked bool // each run of the function gets to the branch
}

func (r *Results) branchOf(branch *ssa.If) *branchInfo {
	if known, ok := r.branches.Load(branch); ok {
		return known.(*branchInfo)
	}
	b := branch.Block()
	info := &branchInfo{stopsAt: -1, outside: r.outside(branch.Cond, b)}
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
// condition. For First, Loop, and Ends, first is the index of the first step.
func (r *Results) kindOf(d *draft, branch *ssa.If, q question) (kind Kind, first int) {
	b := branch.Block()
	if i, ok := r.loopStep(branch); ok {
		if !d.hasFreeSource(branch.Cond) {
			return Ends, i
		}
		return Loop, i
	}
	free := d.isFree(q)
	if b.Succs[0].Comment == "rangeint.body" { // the condition before the first iteration of for range n
		if !free || !d.hasFreeSource(branch.Cond) {
			return All, 0
		}
		return First, 0
	}
	if holds, ok := d.usualStatus(q); ok && free {
		if holds {
			return First, 0
		}
		return First, 1
	}
	info := r.branchOf(branch)
	if free && (info.outside || d.isOutside(q)) {
		return Any, 0
	}
	// A function that always panics, or that always ends the process, has no use. Thus the other step is possible, if each run of the
	// function gets to the condition. After a failure, a condition can know about the failure.
	if info.stopsAt >= 0 && info.alwaysAsked && !d.isExamined(d.term(branch.Cond), true) {
		return First, 1 - info.stopsAt
	}
	if i, ok := successStep(branch); ok && free {
		return First, i
	}
	return All, 0
}

// successStep reports whether branch examines the error of a call, and which step the function takes after a success. Each
// call can succeed, unless its function gives only errors.
func successStep(branch *ssa.If) (step int, ok bool) {
	cond, isNil := engine.PeelNot(branch.Cond, true)
	test, ok := cond.(*ssa.BinOp)
	if !ok || !engine.IsNilConst(test.Y) || !isError(test.X.Type()) || test.Op != token.EQL && test.Op != token.NEQ {
		return 0, false
	}
	var call *ssa.Call
	switch x := engine.LastValue(test.X).(type) {
	case *ssa.Call:
		call = x
	case *ssa.Extract:
		call, _ = x.Tuple.(*ssa.Call)
	}
	if call == nil || AlwaysFails(call.Call.StaticCallee()) {
		return 0, false
	}
	if isNil != (test.Op == token.EQL) {
		return 1, true
	}
	return 0, true
}

// AlwaysFails reports whether each return of fn gives a new error, as in a method that is not implemented.
func AlwaysFails(fn *ssa.Function) bool {
	if fn == nil || len(fn.Blocks) == 0 {
		return false
	}
	return !slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover || len(ret.Results) == 0 {
			return false
		}
		return !newError(engine.ReturnedValue(ret, len(ret.Results)-1))
	})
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
	key := d.terms[q.about].key
	switch key.op {
	case opIs, opAs, opKind, opEqual:
		return d.isOutsideError(key.a)
	case opStatus:
		result, ok := d.terms[key.a].key.v.(*ssa.Extract)
		return ok && isCall(result.Tuple)
	case opValue, opContent:
		if result, ok := key.v.(*ssa.Extract); ok && result.Index == 0 && q.ask == asksNumber {
			_, ok := result.Tuple.(*ssa.Select)
			return ok
		}
		return q.ask == asksNil && d.isOutsideError(q.about)
	}
	return false
}

func (d *draft) isOutsideError(t int) bool {
	key := d.terms[t].key
	return d.get(t).outside || key.op == opValue && isError(key.v.Type()) && d.outcomes.errorOutside(key.v, make(map[ssa.Value]bool))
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
	switch x := cond.(type) {
	case *ssa.BinOp:
		if index, ok := x.X.(*ssa.Extract); ok && index.Index == 0 {
			if sel, ok := index.Tuple.(*ssa.Select); ok {
				return selectable(sel, x.Y)
			}
		}
		switch {
		case isError(x.X.Type()) && !engine.IsNilConst(x.X):
			return r.errorOutside(x.X, make(map[ssa.Value]bool))
		case isError(x.Y.Type()) && !engine.IsNilConst(x.Y):
			return r.errorOutside(x.Y, make(map[ssa.Value]bool))
		}
		return (isStatus(x.X) && isConst(x.Y) || isStatus(x.Y) && isConst(x.X)) && !r.shape(x.Parent()).setsStatus
	case *ssa.Call:
		// The error can also be a different one.
		callee := x.Call.StaticCallee()
		return engine.SSAFuncIs(callee, "errors.Is", "os.IsNotExist", "os.IsExist", "os.IsPermission", "os.IsTimeout") &&
			r.errorOutside(x.Call.Args[0], make(map[ssa.Value]bool))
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

// errorOutside reports whether the error v can be nil or not nil for a reason outside of the program. seen has
// the values that the caller already examines.
func (r *Results) errorOutside(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true // the other values of the phi tell
	}
	seen[v] = true
	switch x := engine.LastValue(v).(type) {
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && x.Index == call.Call.Signature().Results().Len()-1 && r.CanFail(&call.Call)
	case *ssa.Call:
		return r.CanFail(&x.Call)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if !r.errorOutside(edge, seen) {
				return false
			}
		}
		return true
	case *ssa.UnOp:
		variable, ok := x.X.(*ssa.Alloc)
		if !ok || x.Op != token.MUL {
			return false
		}
		values, known := valuesOf(variable)
		return known && len(values) > 0 && !slices.ContainsFunc(values, func(v ssa.Value) bool { return !r.errorOutside(v, seen) })
	}
	return false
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

// examine finds which functions can fail: those of the package, and those that they call.
func (r *Results) examine() {
	var own []*ssa.Function // the functions whose code tells the answer
	add := func(fn *ssa.Function) {
		if fn == nil {
			return
		}
		if _, known := r.canFail[fn]; known {
			return
		}
		r.canFail[fn] = false
		if results := fn.Signature.Results(); results.Len() == 0 || !isError(results.At(results.Len()-1).Type()) {
			return
		}
		if obj, ok := engine.Declared(fn).Object().(*types.Func); ok && obj.Pkg() != nil {
			if obj.Pkg() != r.pass.Pkg {
				r.canFail[fn] = r.pass.ImportObjectFact(obj.Origin(), new(facts.CanFail))
				return
			}
			if callsSystem(obj.Pkg().Path()) {
				r.canFail[fn] = true
				return
			}
		}
		own = append(own, fn)
	}
	calls := func(fn *ssa.Function) {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(ssa.CallInstruction); ok {
					add(call.Common().StaticCallee())
					for _, arg := range call.Common().Args {
						add(engine.FuncValue(arg))
					}
				}
			}
		}
	}
	for _, fn := range r.prog.Funcs {
		add(fn)
		calls(fn)
	}
	for i := 0; i < len(own); i++ {
		calls(own[i]) // also the wrappers of methods, and the instances of generic functions
	}
	for changed := true; changed; {
		changed = false
		for _, fn := range own {
			if !r.canFail[fn] && r.givesFailure(fn) {
				r.canFail[fn], changed = true, true
			}
		}
	}
}

// CanFail reports whether the call can give an error for a reason outside of the program.
func (r *Results) CanFail(call *ssa.CallCommon) bool {
	if results := call.Signature().Results(); results.Len() == 0 || !isError(results.At(results.Len()-1).Type()) {
		return false
	}
	if onlyMemory(call) {
		return false
	}
	if call.IsInvoke() {
		return !convertsData(call.Method)
	}
	// A function value that the function calls has no known callee. The caller of the function knows more: a call such as
	// retry(func() error { return os.Remove(name) }) fails if its argument fails.
	if callee := call.StaticCallee(); callee != nil && r.canFail[callee] {
		return true
	}
	return slices.ContainsFunc(call.Args, func(arg ssa.Value) bool { return r.canFail[engine.FuncValue(arg)] })
}

// givesFailure reports whether a return of fn gives the error of a call that can fail, or runs only after such an error.
func (r *Results) givesFailure(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover || engine.Excluded(b) {
			return false
		}
		err := engine.ReturnedValue(ret, len(ret.Results)-1)
		return !engine.IsNilConst(err) && (r.canBeFailure(err, make(map[ssa.Value]bool)) || r.afterFailure(b, make(map[ssa.Value]bool)))
	})
}

// canBeFailure reports whether one of the values that v can have is the error of a call that can fail. It adds v to seen.
func (r *Results) canBeFailure(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return false
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && x.Index == call.Call.Signature().Results().Len()-1 && (r.CanFail(&call.Call) || r.givesArgument(&call.Call, seen))
	case *ssa.Call:
		return r.CanFail(&x.Call) || r.givesArgument(&x.Call, seen)
	case *ssa.Phi:
		for i, edge := range x.Edges {
			if r.canBeFailure(edge, seen) || newError(edge) && r.afterFailure(x.Block().Preds[i], seen) {
				return true
			}
		}
	case *ssa.UnOp:
		variable, ok := x.X.(*ssa.Alloc)
		if !ok || x.Op != token.MUL {
			return false
		}
		values, _ := valuesOf(variable)
		return slices.ContainsFunc(values, func(v ssa.Value) bool { return r.canBeFailure(v, seen) })
	}
	return false
}

// givesArgument reports whether the call gets the error of a call that can fail, and possibly gives it back, as a function
// that adds text to an error does.
func (r *Results) givesArgument(call *ssa.CallCommon, seen map[ssa.Value]bool) bool {
	fn := call.StaticCallee()
	results := call.Signature().Results()
	if fn == nil || results.Len() == 0 || !isError(results.At(results.Len()-1).Type()) {
		return false
	}
	gives := slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		return ok && b != fn.Recover && !engine.IsNilConst(engine.ReturnedValue(ret, len(ret.Results)-1))
	})
	return gives && slices.ContainsFunc(call.Args, func(arg ssa.Value) bool {
		return isError(arg.Type()) && r.canBeFailure(arg, seen)
	})
}

// afterFailure reports whether block b runs only after a failure that has a reason outside of the program. The function then
// possibly makes an error with more text. The search does not look again at the values in seen: in a loop, an error can come
// from the error of the iteration before.
func (r *Results) afterFailure(b *ssa.BasicBlock, seen map[ssa.Value]bool) bool {
	after := false
	engine.VisitConditions(b.Instrs[len(b.Instrs)-1], func(branch *ssa.If, holds bool) bool {
		cond, holds := engine.PeelNot(branch.Cond, holds)
		if test, ok := cond.(*ssa.BinOp); ok && engine.IsNilConst(test.Y) && holds == (test.Op == token.NEQ) {
			after = isError(test.X.Type()) && r.canBeFailure(test.X, seen)
		}
		return !after
	})
	return after
}

// callsSystem reports whether the functions of the package with the path call the operating system.
func callsSystem(path string) bool {
	switch path {
	case "syscall", "internal/poll", "internal/syscall/unix", "internal/syscall/windows", "golang.org/x/sys/unix", "golang.org/x/sys/windows":
		return true
	}
	return false
}

// convertsData reports whether an interface method only converts a value, as MarshalJSON does. Most values never give an
// error.
func convertsData(method *types.Func) bool {
	return strings.HasPrefix(method.Name(), "Marshal") || strings.HasPrefix(method.Name(), "Unmarshal") ||
		strings.HasPrefix(method.Name(), "Append") || method.Pkg() != nil && method.Pkg().Path() == "encoding"
}

// memoryTypes are types of the standard library whose methods only work with memory.
var memoryTypes = []string{"*bytes.Buffer", "*bytes.Reader", "*strings.Reader", "*strings.Builder", "hash.Hash", "hash.Hash32", "hash.Hash64"}

// onlyMemory reports whether the call reads and writes only memory: each reader and each writer that it gets is one of
// memoryTypes, or an object that works with such ones.
func onlyMemory(call *ssa.CallCommon) bool {
	streams := slices.Clone(call.Args)
	if call.IsInvoke() {
		streams = append(streams, call.Value)
	}
	memory := false
	for _, arg := range streams {
		switch inMemory(arg, 0) {
		case streamOutside:
			return false
		case streamMemory:
			memory = true
		}
	}
	return memory
}

type stream int

const (
	noStream stream = iota
	streamMemory
	streamOutside
)

const maxStreams = 4 // readers and writers that use each other

// inMemory tells which kind of reader or writer v is.
func inMemory(v ssa.Value, depth int) stream {
	if iface, ok := v.(*ssa.MakeInterface); ok {
		v = iface.X
	}
	if change, ok := v.(*ssa.ChangeInterface); ok {
		v = change.X
	}
	if slices.Contains(memoryTypes, types.TypeString(v.Type(), nil)) {
		return streamMemory
	}
	var made *ssa.Call
	switch x := v.(type) {
	case *ssa.Call:
		made = x
	case *ssa.Extract:
		made, _ = x.Tuple.(*ssa.Call)
	}
	if made != nil && depth < maxStreams && wrapsStreams(made.Call.StaticCallee()) {
		kind := noStream
		for _, arg := range made.Call.Args {
			kind = max(kind, inMemory(arg, depth+1))
		}
		if kind != noStream {
			return kind
		}
	}
	if reads(v.Type()) {
		return streamOutside
	}
	return noStream
}

// wrapsStreams reports whether fn is a function of the standard library, such as json.NewEncoder, whose result works with
// the readers and the writers that the function gets.
func wrapsStreams(fn *ssa.Function) bool {
	if fn == nil || fn.Pkg == nil {
		return false
	}
	first, _, _ := strings.Cut(fn.Pkg.Pkg.Path(), "/")
	return slices.Contains([]string{"archive", "bufio", "compress", "encoding", "io", "text"}, first)
}

// reads reports whether a value of type t is a reader or a writer.
func reads(t types.Type) bool {
	for _, name := range []string{"Read", "Write"} {
		if obj, _, _ := types.LookupFieldOrMethod(t, true, nil, name); obj != nil {
			if _, ok := obj.(*types.Func); ok {
				return true
			}
		}
	}
	return false
}

func isError(t types.Type) bool { return types.Identical(t, types.Universe.Lookup("error").Type()) }
