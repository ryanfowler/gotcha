package errcheck

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckEarlyUses reports a use of a response or a resource that comes before the test of
// the error, as in
//
//	resp, err := http.Get(url)
//	defer resp.Body.Close()
//	if err != nil {
//		return err
//	}
//
// If the call fails, the response is nil, and the use panics. The same is true if the code
// ignores the error:
//
//	resp, _ := http.Get(url)
//	defer resp.Body.Close()
func CheckEarlyUses(c *inspect.Checker) {
	eachNilOnFailure(c, checkEarlyUse)
}

// eachNilOnFailure calls check for each reachable call that gives nil on failure.
func eachNilOnFailure(c *inspect.Checker, check func(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, what string)) {
	for _, fn := range c.Prog.Funcs {
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				if what := nilOnFailure(c, &call.Call); what != "" && !c.Outcomes().NeverFails(&call.Call) {
					check(c, fn, call, what)
				}
			}
		}
	}
}

// nilOnFailure returns the name of the thing that a call opens if the call gives nil for
// it when it fails, and nil has no methods that work. It returns "" for other calls, and for
// a helper function that possibly gives something else with its error.
func nilOnFailure(c *inspect.Checker, call *ssa.CallCommon) string {
	callee, results := engine.CalleeOf(call), call.Signature().Results()
	if callee == nil {
		return ""
	}
	if c.GetsObject(call) || inspect.GivesResponse(call) {
		return response
	}
	fn := call.StaticCallee()
	if engine.SSAFuncIs(fn, "os.Stat", "os.Lstat") {
		return fileInfo
	}
	if fn != nil {
		r, _ := inspect.Acquirers.Of(fn)
		if r != nil && !nilWorks[types.TypeString(call.Signature().Results().At(0).Type(), nil)] {
			return r.Name
		}
		if r != nil {
			return ""
		}
		if c.HelperOf(fn) != nil {
			switch result := results.At(0).Type(); {
			case nilWorks[types.TypeString(result, nil)] || !c.GivesNilWithError(fn):
				return ""
			case engine.PointsTo(result, "net/http.Response"):
				return response
			}
			return plainValue
		}
	}
	if r := c.ResourceFrom(call); r != nil {
		return r.Name
	}
	if fn != nil && c.GivesNilWithError(fn) {
		return plainValue
	}
	return ""
}

// givesNil reports whether the code shows that a failed call gives nil. what is the result of nilOnFailure for the call. The documentation of
// net/http and os shows it, but a type of the program with the method RoundTrip can do something else. (*http.Client).Do also gives a
// response with an error if the function CheckRedirect fails, but not if the network fails.
func givesNil(c *inspect.Checker, call *ssa.CallCommon, what string) bool {
	fn := call.StaticCallee()
	if standard := engine.CalleeOf(call).Pkg(); fn != nil && standard != nil && (what == response && standard.Path() == "net/http" || what == fileInfo) {
		return true
	}
	return fn != nil && c.GivesNilWithError(fn)
}

// plainValue is the name of the result of a function that opens nothing, but gives nil with
// an error.
const plainValue = "value"

// response is the name of the result of a request.
const response = "response"

// fileInfo is the name of the result of os.Stat.
const fileInfo = "file information"

// nilWorks holds the types whose method Close gives an error, or does nothing, for nil. A query of
// pgx gives a result set that holds the error, QueryRow a row that holds it, and Begin of gorm a transaction that holds it.
var nilWorks = map[string]bool{
	"*os.File":                             true,
	"*net.TCPConn":                         true,
	"*net.UDPConn":                         true,
	"*net.UnixConn":                        true,
	"*net.IPConn":                          true,
	"*net.TCPListener":                     true,
	"*net.UnixListener":                    true,
	"*github.com/nats-io/nats.go.Conn":     true,
	"*github.com/minio/minio-go/v6.Object": true,
	"*github.com/minio/minio-go/v7.Object": true,
	"github.com/jackc/pgx/v4.Rows":         true,
	"github.com/jackc/pgx/v5.Rows":         true,
	"*database/sql.Row":                    true,
	"*gorm.io/gorm.DB":                     true,
	"*github.com/jinzhu/gorm.DB":           true,
}

// checkEarlyUse examines the instructions that always run after call, up to the first test.
func checkEarlyUse(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, what string) {
	a := inspect.Acquired(call)
	if a.Value == nil {
		return
	}
	ignored := a.Err == nil || len(*a.Err.Referrers()) == 0
	if ignored && (what == plainValue || what == fileInfo) {
		return // the call possibly cannot fail with these arguments, such as the path of a file that the program made
	}
	var failures []inspect.Edge
	succeeds := func(from, to *ssa.BasicBlock) bool {
		return !ignored && slices.Contains(inspect.NilCheckEdges(a.Err, true), inspect.Edge{from, to})
	}
	if !ignored {
		if failures = inspect.NilCheckEdges(a.Err, false); len(failures) == 0 {
			return
		}
	}
	for _, instr := range alwaysAfter(call, func(ssa.Value) bool { return false }) {
		if !ignored && usesValue(instr, a.Err) {
			return
		}
		use := failedUse(c.Outcomes(), instr, a.Value)
		if use.pos.IsValid() && what == plainValue && !use.shown {
			continue
		}
		if ignored && !use.pos.IsValid() && givesValue(instr, a.Value) {
			return // such as require.NotNil(t, resp)
		}
		if !use.pos.IsValid() || use.deferred && !c.Outcomes().RunsDeferred(use.instr, succeeds) {
			continue
		}
		source := engine.CalleeOf(&call.Call).Name()
		consequence := "this code then panics"
		if use.deferred {
			consequence = "this call then panics when the function returns"
		}
		title, fix := "the "+what+" is used, but the error of the call is ignored", "examine the error of the call first"
		evidence := []report.Evidence{
			{Pos: call.Pos(), Label: "the call gives the " + what + " and an error here"},
			{Pos: use.pos, Label: "the code uses the " + what + " here", Kind: report.StepConflict},
		}
		if !ignored {
			test := failures[0][0].Instrs[len(failures[0][0].Instrs)-1].(*ssa.If).Cond.Pos()
			title, fix = "the "+what+" is used before the error check", "move it after the error check at "+c.At(test)
			evidence = append(evidence, report.Evidence{Pos: test, Label: "the code examines the error here"})
		}
		f := c.Emit(fn, report.RuleEarlyUse, use.pos, engine.Frame(fn).RelString(c.Pass.Pkg), title,
			fmt.Sprintf("the %s from %s is nil if the call fails, and %s; %s", what, source, consequence, fix), evidence)
		if f != nil && use.shown && givesNil(c, &call.Call, what) {
			switch {
			case !c.Outcomes().CouldFail(call):
				f.Confirm(assumesFailure)
			case c.Outcomes().CanStop(call, use.instr) || use.deferred && c.Outcomes().MayExitAfter(use.instr, succeeds):
				f.Confirm(assumesReturn)
			default:
				f.Confirm()
			}
		}
		return
	}
}

// givesValue reports whether instr gives v to a function that can examine it.
func givesValue(instr ssa.Instruction, v ssa.Value) bool {
	if boxed, ok := instr.(*ssa.MakeInterface); ok {
		return holds(boxed.X, v)
	}
	call, ok := instr.(*ssa.Call)
	return ok && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool { return holds(arg, v) })
}

// alwaysAfter returns the instructions that always run after instr, up to the first branch
// or the end of the program. The condition of a helper that checks its argument, as in require.True(t, ok),
// is no branch if isOther reports true for it: the other way ends the run.
func alwaysAfter(instr ssa.Instruction, isOther func(cond ssa.Value) bool) []ssa.Instruction {
	b := instr.Block()
	after := b.Instrs[slices.Index(b.Instrs, instr)+1:]
	next := func(b *ssa.BasicBlock) *ssa.BasicBlock {
		if len(b.Succs) == 1 {
			return b.Succs[0]
		}
		if branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If); ok && isOther(branch.Cond) {
			for _, to := range b.Succs {
				if engine.PassedCheck(b, to) != nil {
					return to
				}
			}
		}
		return nil
	}
	seen := []*ssa.BasicBlock{b}
	for b = next(b); b != nil && !slices.Contains(seen, b); b = next(b) {
		seen = append(seen, b)
		after = slices.Concat(after, b.Instrs)
	}
	return after
}

// usesValue reports whether instr can examine v, or a variable that holds it.
func usesValue(instr ssa.Instruction, v ssa.Value) bool {
	if store, ok := instr.(*ssa.Store); ok && store.Val == v {
		return false
	}
	if load, ok := instr.(*ssa.UnOp); ok && holds(load, v) {
		return true
	}
	return slices.ContainsFunc(instr.Operands(nil), func(op *ssa.Value) bool { return *op == v })
}

// holds reports whether x is v, or the value of a variable that gets only v.
func holds(x, v ssa.Value) bool {
	if x == v {
		return true
	}
	load, ok := x.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	val, ok := engine.SoleValue(load.X)
	return ok && val == v
}

// nilUse is code that panics if a value is nil. The zero value is no such code.
type nilUse struct {
	instr    ssa.Instruction
	pos      token.Pos
	deferred bool // the code is a deferred call that panics at the end of the function
	// shown is false if the panic depends on the code of a method that is not known: a method can work for nil.
	shown bool
}

// panicsOnNil returns the code of instr that panics if v is nil when instr runs. It does not look into a function literal; see failedUse.
func panicsOnNil(instr ssa.Instruction, v ssa.Value) nilUse {
	if field, ok := instr.(*ssa.FieldAddr); ok && holds(field.X, v) {
		return nilUse{instr: instr, pos: field.Pos(), shown: true}
	}
	call, ok := instr.(ssa.CallInstruction)
	if !ok {
		return nilUse{}
	}
	common := call.Common()
	// An interface call evaluates its method table at the defer statement,
	// so a nil interface panics immediately rather than when the function returns.
	if common.IsInvoke() {
		if holds(common.Value, v) {
			return nilUse{instr: instr, pos: call.Pos(), shown: true}
		}
		return nilUse{}
	}
	_, deferred := instr.(*ssa.Defer)
	if callee := common.StaticCallee(); callee != nil && callee.Signature.Recv() != nil && len(common.Args) > 0 && holds(common.Args[0], v) {
		return nilUse{instr: instr, pos: call.Pos(), deferred: deferred, shown: readsReceiver(common)}
	}
	return nilUse{}
}

// readsReceiver reports whether a method always reads its receiver, so that a call of it
// with nil panics. A method can also work for nil, or recover from the panic in a deferred call.
func readsReceiver(call *ssa.CallCommon) bool {
	if call.IsInvoke() {
		return true
	}
	fn := call.StaticCallee()
	if fn == nil || len(fn.Blocks) == 0 || fn.Signature.Recv() == nil {
		return false
	}
	for _, instr := range fn.Blocks[0].Instrs {
		switch x := instr.(type) {
		case *ssa.Defer:
			return false
		case *ssa.FieldAddr:
			if x.X == fn.Params[0] {
				return true
			}
		}
	}
	return false
}
