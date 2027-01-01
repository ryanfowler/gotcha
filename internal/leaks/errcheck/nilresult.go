package errcheck

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// Some functions give nil without an error if they find nothing. A caller that examines only the error then
// uses the nil result:
//
//	func (s *store) find(id string) (*user, error) {
//		...
//		if errors.Is(err, sql.ErrNoRows) {
//			return nil, nil
//		}
//
//	u, err := s.find(id)
//	if err != nil {
//		return err
//	}
//	fmt.Println(u.Name) // panics if there is no such user

// NilResultAnalyzer finds the functions that can give nil without an error. It exports a fact for each of
// them, so that the leaks module also knows the functions of other packages.
var NilResultAnalyzer = &analysis.Analyzer{
	Name:       "gotchanilresults",
	Doc:        "finds the functions that can give a nil result without an error",
	Requires:   []*analysis.Analyzer{engine.Analyzer, outcome.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.NilWithoutError)},
	ResultType: reflect.TypeFor[nilResults](),
	Run: func(pass *analysis.Pass) (any, error) {
		n := nilResults{pass, map[*ssa.Function]*ssa.Return{}, map[*ssa.Return]bool{}}
		// A function can pass on the results of a different one, so the search continues until it finds no new
		// function.
		engine.Repeat(pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs, func(fn *ssa.Function) bool {
			if n.known[fn] != nil {
				return false
			}
			ret := n.nilReturn(fn)
			if ret == nil {
				return false
			}
			n.known[fn] = ret
			return true
		})
		outcomes := pass.ResultOf[outcome.Analyzer].(*outcome.Results)
		for fn := range n.known {
			if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj {
				reason := n.reasonOf(outcomes, fn, nil)
				pass.ExportObjectFact(obj, &reason)
			}
		}
		return n, nil
	},
}

// nilResults tells which functions can give nil as their first result, and no error.
type nilResults struct {
	pass *analysis.Pass
	// known holds a return statement that gives nil without an error.
	known map[*ssa.Function]*ssa.Return
	// stays holds the answers of staysNil. The search of Run asks again for each round.
	stays map[*ssa.Return]bool
}

// sendsData matches the names of functions that send data to a server. The server then usually gives an answer, and
// the client library gives nil only for an unusual server.
var sendsData = inspect.NameWords{MatchCase: true, Starts: inspect.Words("Write Create Update Put Post Patch Save Add Delete Set Send")}

// gives reports whether fn can give nil without an error. ret is the return statement, or nil if fn is in a different package.
func (n nilResults) gives(fn *ssa.Function) (ret *ssa.Return, ok bool) {
	fn = engine.Declared(fn)
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == n.pass.Pkg {
		ret = n.known[fn]
		return ret, ret != nil
	}
	return nil, obj.Pkg() != nil && !sendsData.Matches(obj.Name()) && givesNilOrError(fn.Signature) && n.pass.ImportObjectFact(obj.Origin(), new(facts.NilWithoutError))
}

// givesNilOrError reports whether a function has a first result that panics if it is nil, a last result for the
// error, and no other result that can tell that there is no value. A function with two results of the same type usually
// describes a state, and its callers often know from this state that there is a value.
func givesNilOrError(sig *types.Signature) bool {
	results := sig.Results()
	if results.Len() < 2 || !inspect.IsError(results.At(results.Len()-1).Type()) || inspect.IsError(results.At(0).Type()) {
		return false
	}
	switch results.At(0).Type().Underlying().(type) {
	case *types.Pointer, *types.Interface:
	default:
		return false
	}
	for i := 1; i < results.Len()-1; i++ {
		if t := results.At(i).Type(); inspect.IsBasic(t, types.IsBoolean) || inspect.IsError(t) || types.Identical(t, results.At(0).Type()) {
			return false
		}
	}
	return true
}

// ways is the part of outcome.Results that reasonOf uses. A test counts the searches.
type ways interface {
	Fails(instr ssa.Instruction) bool
	WayTo(from, to ssa.Instruction, stop func(ssa.Instruction) bool, free func(branch *ssa.If, holds bool) bool) (open *outcome.Open, found bool)
	WayPast(from, to ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (open *outcome.Open, found bool)
}

// reasonOf tells why fn, a function for which gives is true, gives nil without an error. If the reason is a failure outside of the program, a
// caller cannot know that there is a value:
//
//	if err != nil {
//		log.Print(err)
//		return nil, nil
//	}
//
// call is the call of fn whose result matters, or nil for each call.
func (n nilResults) reasonOf(outcomes ways, fn *ssa.Function, call *ssa.CallCommon) facts.NilWithoutError {
	reason := n.reasonWithin(outcomes, fn, call, 10)
	if reason.NoEntry && answersItself(n.pass.Pkg) {
		return facts.NilWithoutError{}
	}
	return reason
}

// reasonWithin is reasonOf for a result that at most depth functions give to each other. It asks for the way to the return statement last,
// because this search can be long.
func (n nilResults) reasonWithin(outcomes ways, fn *ssa.Function, call *ssa.CallCommon, depth int) (reason facts.NilWithoutError) {
	if call != nil && readsServer(call) {
		return facts.NilWithoutError{Sure: true, NoEntry: true}
	}
	ret, ok := n.gives(fn)
	switch {
	case !ok || depth == 0:
		return reason
	case ret == nil:
		n.pass.ImportObjectFact(engine.Declared(fn).Object().(*types.Func).Origin(), &reason)
		return reason
	case slices.ContainsFunc(ret.Results, changesLater):
		return reason
	}
	value, ok := engine.ReturnedValue(ret, 0).(*ssa.Extract)
	if !ok {
		if hasNoEntry(outcomes, ret, call) {
			return facts.NilWithoutError{Sure: true, NoEntry: true}
		}
		if outcomes.Fails(ret) && hasRun(outcomes, nil, ret) {
			reason.Sure = true
		}
		return reason
	}
	inner := value.Tuple.(*ssa.Call)
	reason = n.reasonWithin(outcomes, inner.Call.StaticCallee(), &inner.Call, depth-1)
	// The reason shows a run in which inner returns.
	if reason.Sure && hasRun(outcomes, nil, inner) && hasRun(outcomes, inner, ret) {
		return reason
	}
	return facts.NilWithoutError{}
}

// hasRun reports whether some run surely gets from the instruction from to the instruction to; see [outcome.Results.WayTo].
func hasRun(outcomes ways, from, to ssa.Instruction) bool {
	open, found := outcomes.WayTo(from, to, nil, nil)
	return found && open == nil
}

// hasNoEntry reports whether a run surely gets to ret because a server answers that it does not have the value:
//
//	if resp.StatusCode == http.StatusNotFound {
//		return nil, nil
//	}
//
// call is the call of the function, or nil if it is not known.
func hasNoEntry(outcomes ways, ret *ssa.Return, call *ssa.CallCommon) bool {
	free := func(branch *ssa.If, holds bool) bool {
		return tellsNoEntry(branch, holds) || gives(call, branch.Cond, holds)
	}
	return slices.ContainsFunc(ret.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		branch, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok {
			return false
		}
		for i, holds := range []bool{true, false} {
			if !tellsNoEntry(branch, holds) {
				continue
			}
			other := func(from, to *ssa.BasicBlock) bool { return from == b && to != b.Succs[i] }
			before, isReached := outcomes.WayTo(nil, branch, nil, free)
			after, returns := outcomes.WayPast(branch, ret, nil, other)
			return isReached && before == nil && returns && after == nil
		}
		return false
	})
}

// gives reports whether cond is a parameter to which call gives the constant holds. call can be nil. The call of a method value, as in
// f := c.read; f(true), has no argument for the receiver, so its arguments do not agree with the parameters.
func gives(call *ssa.CallCommon, cond ssa.Value, holds bool) bool {
	param, ok := cond.(*ssa.Parameter)
	if call == nil || !ok || param.Parent() != engine.Declared(call.StaticCallee()) || len(call.Args) != len(param.Parent().Params) {
		return false
	}
	given, ok := call.Args[slices.Index(param.Parent().Params, param)].(*ssa.Const)
	return ok && given.Value != nil && given.Value.Kind() == constant.Bool && constant.BoolVal(given.Value) == holds
}

// answersItself reports whether pkg possibly has its own server: it imports the test servers, or it declares an http.RoundTripper. The program then
// controls the answers.
func answersItself(pkg *types.Package) bool {
	return slices.ContainsFunc(pkg.Imports(), func(p *types.Package) bool { return p.Path() == "net/http/httptest" }) ||
		slices.ContainsFunc(pkg.Scope().Names(), func(name string) bool {
			t, ok := pkg.Scope().Lookup(name).(*types.TypeName)
			if !ok {
				return false
			}
			method, _, _ := types.LookupFieldOrMethod(t.Type(), true, pkg, "RoundTrip")
			_, ok = method.(*types.Func)
			return ok
		})
}

// looksUp has the methods of clients that give nil without an error if the server does not have the path.
var looksUp = engine.NewFuncSet(map[string]string{
	"(*github.com/hashicorp/vault/api.Logical)": "Read ReadWithContext ReadWithData ReadWithDataWithContext List ListWithContext",
})

// readsServer reports whether call is one of looksUp with a path that the program calculates. A constant path is possibly one that each
// server has, such as "sys/mounts".
func readsServer(call *ssa.CallCommon) bool {
	return looksUp.HasSSAFunc(call.StaticCallee()) && !slices.ContainsFunc(call.Args, func(arg ssa.Value) bool {
		_, isConst := inspect.StringConst(arg)
		return isConst
	})
}

// tellsNoEntry reports whether the branch has the result holds if a server answers that it does not have the value.
func tellsNoEntry(branch *ssa.If, holds bool) bool {
	fact, ok := inspect.FactOf(branch.Cond, holds)
	return ok && fact.Holds && fact.IsStatus(http.StatusNoContent, http.StatusNotFound, http.StatusGone)
}

// changesLater reports whether result is a named result that other code can have, such as a closure or a function that gets its
// address. A deferred call of this code can change it.
func changesLater(result ssa.Value) bool {
	load, ok := result.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	variable, ok := load.X.(*ssa.Alloc)
	return ok && slices.ContainsFunc(*variable.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.UnOp, *ssa.DebugRef:
			return false
		case *ssa.Store:
			return x.Addr != variable
		}
		return true
	})
}

// nilReturn returns a return statement of fn that gives nil without an error, or nil.
//
// It ignores a return statement that only depends on the arguments: the caller knows them. It ignores a return statement after which a
// deferred call always gives an error or a value; see staysNil. It also ignores a function that always gives nil, because this is a function
// without an implementation.
func (n nilResults) nilReturn(fn *ssa.Function) *ssa.Return {
	if !givesNilOrError(fn.Signature) {
		return nil
	}
	var found *ssa.Return
	other := false
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || inspect.UnreachableBlock(b) {
			continue
		}
		value, err := engine.ReturnedValue(ret, 0), engine.ReturnedValue(ret, len(ret.Results)-1)
		if engine.IsNilConst(value) && engine.IsNilConst(err) {
			if found == nil && !knownToCaller(ret) && !callsArgument(ret) && !neverRuns(ret) && n.staysNil(ret) {
				found = ret
			}
			continue
		}
		other = true
		first, ok := value.(*ssa.Extract)
		last, ok2 := err.(*ssa.Extract)
		if !ok || !ok2 || first.Tuple != last.Tuple || first.Index != 0 || found != nil {
			continue
		}
		if call, ok := first.Tuple.(*ssa.Call); ok && call.Call.StaticCallee() != nil && len(inspect.NilCheckEdges(first, true)) == 0 {
			if _, ok := n.gives(call.Call.StaticCallee()); ok && n.staysNil(ret) {
				found = ret
			}
		}
	}
	if !other {
		return nil
	}
	return found
}

// staysNil is the function staysNil with a memory.
func (n nilResults) staysNil(ret *ssa.Return) bool {
	stays, ok := n.stays[ret]
	if !ok {
		stays = staysNil(n.pass.ResultOf[outcome.Analyzer].(*outcome.Results), ret)
		n.stays[ret] = stays
	}
	return stays
}

// knownToCaller reports whether the nearest conditions of ret depend only on the arguments of the function:
//
//	if name == "" || !o.enabled {
//		return nil, nil
//	}
func knownToCaller(ret *ssa.Return) bool {
	b := blockStart(ret.Block())
	return len(b.Preds) > 0 && !slices.ContainsFunc(b.Preds, func(pred *ssa.BasicBlock) bool {
		branch, ok := pred.Instrs[len(pred.Instrs)-1].(*ssa.If)
		return !ok || !fromArguments(branch.Cond, 0)
	})
}

// neverRuns reports whether ret needs the value false from a function that gives only true if it gives no error:
//
//	ok, err := isFile(name)
//	if err != nil {
//		return nil, err
//	}
//	if ok {
//		return newFile(name), nil
//	}
//	return nil, nil
func neverRuns(ret *ssa.Return) bool {
	never := false
	engine.Conditions(ret, func(branch *ssa.If, holds bool) {
		result, ok := branch.Cond.(*ssa.Extract)
		if !ok || holds || never {
			return
		}
		call, ok := result.Tuple.(*ssa.Call)
		if !ok || call.Call.StaticCallee() == nil {
			return
		}
		never = trueWithoutError(call.Call.StaticCallee(), result.Index)
	})
	return never
}

// trueWithoutError reports whether each return statement of fn gives an error, or the constant true as the result with
// the index i.
func trueWithoutError(fn *ssa.Function, i int) bool {
	last := fn.Signature.Results().Len() - 1
	if last == i || !inspect.IsError(fn.Signature.Results().At(last).Type()) || len(fn.Blocks) == 0 {
		return false
	}
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || inspect.UnreachableBlock(b) {
			continue
		}
		value, ok := engine.ReturnedValue(ret, i).(*ssa.Const)
		if !ok || value.Value == nil || !constant.BoolVal(value.Value) && !inspect.ReturnsFailure(ret) {
			return false
		}
	}
	return true
}

// callsArgument reports whether the code calls a function that the caller gives directly before ret, such as a
// function that shows the help text and ends the program.
func callsArgument(ret *ssa.Return) bool {
	return slices.ContainsFunc(ret.Block().Instrs, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || call.Call.IsInvoke() {
			return false
		}
		_, param := engine.Origin(call.Call.Value).(*ssa.Parameter)
		return param
	})
}

// describesArgument matches the names of methods that tell a property of their receiver.
var describesArgument = inspect.NameWords{MatchCase: true, Starts: inspect.Words("Is is Has has Get get Len Empty Enabled Should should Can can")}

// fromArguments reports whether v depends only on arguments, constants, and package variables.
func fromArguments(v ssa.Value, depth int) bool {
	if depth > 10 {
		return false
	}
	switch x := v.(type) {
	case *ssa.Const, *ssa.Global, *ssa.Parameter, *ssa.FreeVar:
		return true
	case *ssa.Alloc:
		store := inspect.SoleAllocStore(x.Parent(), x)
		return store != nil && fromArguments(store.Val, depth+1)
	case *ssa.BinOp:
		return fromArguments(x.X, depth+1) && fromArguments(x.Y, depth+1)
	case *ssa.UnOp:
		return x.Op != token.ARROW && fromArguments(x.X, depth+1)
	case *ssa.FieldAddr:
		return fromArguments(x.X, depth+1)
	case *ssa.Field:
		return fromArguments(x.X, depth+1)
	case *ssa.Convert:
		return fromArguments(x.X, depth+1)
	case *ssa.ChangeType:
		return fromArguments(x.X, depth+1)
	case *ssa.Extract: // the result of a type assertion
		assert, ok := x.Tuple.(*ssa.TypeAssert)
		return ok && fromArguments(assert.X, depth+1)
	case *ssa.Call:
		if !inspect.IsBuiltin(&x.Call, "len") {
			callee := engine.CalleeOf(&x.Call)
			if callee == nil || !describesArgument.Matches(callee.Name()) && (callee.Pkg() == nil || callee.Pkg().Path() != "strings") {
				return false
			}
		}
		return !slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool { return !fromArguments(arg, depth+1) }) &&
			(!x.Call.IsInvoke() || fromArguments(x.Call.Value, depth+1))
	}
	return false
}

// CheckNilResults reports the uses of a result that can be nil although there is no error.
func CheckNilResults(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil {
					if ret, ok := c.Pass.ResultOf[NilResultAnalyzer].(nilResults).gives(call.Call.StaticCallee()); ok && !helpsTest(fn) {
						checkNilResult(c, fn, call, ret)
					}
				}
			}
		}
	}
}

func checkNilResult(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, nilReturn *ssa.Return) {
	a := inspect.Acquired(call)
	if a.Value == nil || a.Err == nil || len(*a.Err.Referrers()) == 0 {
		return
	}
	known := inspect.NilCheckEdges(a.Value, false) // after these edges, there is an error, or the value is not nil
	for _, step := range failedSteps(a.Err) {
		if !step.partial || step.match {
			known = append(known, step.Edge)
		}
	}
	blocked := func(from, to *ssa.BasicBlock) bool { return slices.Contains(known, inspect.Edge{from, to}) }
	instr, use := firstNilUse(c, call, a.Value, blocked)
	if !use.IsValid() {
		return
	}
	name := engine.CalleeOf(&call.Call).Name()
	advice, label := "examine if the result is nil", "the code uses the value without a check"
	checked := inspect.NilCheckEdges(a.Value, true)
	unchecked := func(from, to *ssa.BasicBlock) bool {
		return blocked(from, to) || slices.Contains(checked, inspect.Edge{from, to})
	}
	if !reachesDecided(c.Outcomes(), call, instr, stopsNil(c.Outcomes(), call, a.Value), unchecked) {
		advice, label = "do not use the result if the check finds nil", "the code uses the value, although a check before found that it is nil"
	}
	evidence := []report.Evidence{{Pos: call.Pos(), Label: "the call gives the value here"}}
	if nilReturn != nil {
		evidence = append(evidence, report.Evidence{Pos: nilReturn.Pos(), Label: name + " gives nil without an error here"})
	}
	f := c.Emit(fn, report.RuleNilResultUse, use, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the result of "+name+" can be nil without an error",
		fmt.Sprintf("%s can give nil and no error, and this code then panics; %s, or let %s give an error", name, advice, name),
		append(evidence, report.Evidence{Pos: use, Label: label, Kind: report.StepConflict}))
	if f == nil {
		return
	}
	reason := c.Pass.ResultOf[NilResultAnalyzer].(nilResults).reasonOf(c.Outcomes(), call.Call.StaticCallee(), &call.Call)
	if !reason.Sure || !reason.NoEntry && possiblyExists(c, call, instr, maxCallers) {
		return
	}
	again := func(other ssa.Instruction) bool { return other == call }
	switch open, found := c.Outcomes().WayPast(call, instr, again, blocked); {
	case !found:
	case open != nil:
		f.Confirm(outcome.Doubt(c.Pass.Fset, open))
	case checksOther(call, instr, a.Value):
		f.Confirm("The other check for nil on this path is about a different value.")
	case c.Outcomes().CanStop(call, instr):
		f.Confirm(assumesReturn)
	default:
		f.Confirm()
	}
}

// maxCallers is the largest number of functions, each the caller of the next, that possiblyExists examines.
const maxCallers = 3

// possiblyExists reports whether the program possibly knows before the instruction use that call gives a value: different code made the value
// or looked for it, or the name of the value comes from a place that possibly has only names of existing values:
//
//	if err := save(name); err != nil {
//		return err
//	}
//	c, err := load(name)
func possiblyExists(c *inspect.Checker, call ssa.CallInstruction, use ssa.Instruction, depth int) bool {
	if depth == 0 {
		return true
	}
	hasName := false // a different value can have a different name
	for _, arg := range objectsOf(call) {
		switch arg.Type().Underlying().(type) {
		case *types.Pointer, *types.Interface, *types.Signature, *types.Chan:
			continue
		}
		if !isInput(arg, make(map[ssa.Value]bool)) {
			return true
		}
		_, fixed := arg.(*ssa.Const)
		hasName = hasName || !fixed
	}
	prepares := func(instr ssa.Instruction) bool {
		if hasName {
			return concerns(instr, call)
		}
		other, ok := instr.(ssa.CallInstruction)
		return ok && other != call && !changesNothing(other)
	}
	fn := call.Parent()
	if engine.AnyInstr(fn, func(instr ssa.Instruction) bool { return prepares(instr) && engine.MayPrecede(instr, use, nil) }) {
		return true
	}
	if outer := fn.Parent(); outer != nil && engine.AnyInstr(outer, prepares) {
		return true
	}
	calls, known := c.Prog.CallsOf(fn)
	return known && !slices.ContainsFunc(calls, func(call ssa.CallInstruction) bool { return !possiblyExists(c, call, call, depth-1) })
}

// isInput reports whether v can be any value: it depends only on constants, parameters, package variables, and the input of the program.
func isInput(v ssa.Value, seen map[ssa.Value]bool) bool {
	v = engine.Origin(v)
	if seen[v] {
		return true
	}
	seen[v] = true
	all := func(values ...ssa.Value) bool {
		return !slices.ContainsFunc(values, func(v ssa.Value) bool { return v != nil && !isInput(v, seen) })
	}
	switch x := v.(type) {
	case *ssa.Const, *ssa.Parameter, *ssa.Global:
		return true
	case *ssa.UnOp:
		return x.Op != token.ARROW && all(x.X)
	case *ssa.BinOp:
		return all(x.X, x.Y)
	case *ssa.FieldAddr:
		return all(x.X)
	case *ssa.Field:
		return all(x.X)
	case *ssa.IndexAddr:
		return all(x.X, x.Index)
	case *ssa.Index:
		return all(x.X, x.Index)
	case *ssa.Slice:
		return all(x.X, x.Low, x.High)
	case *ssa.Convert:
		return all(x.X)
	case *ssa.Phi:
		return all(x.Edges...)
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		return callee != nil && !x.Call.IsInvoke() && (onlyMakesText(callee) || engine.SSAFuncIs(x.Call.StaticCallee(), "os.Getenv", "flag.Arg", "(*net/http.Request).FormValue",
			"(*net/http.Request).PostFormValue", "(*net/http.Request).PathValue", "(*net/url.URL).Query", "(net/url.Values).Get", "(net/http.Header).Get")) &&
			all(inspect.ArgsOf(&x.Call)...)
	}
	return false
}

// checksOther reports whether the code between call and use compares a value with nil that has the type of v, but is not v. It can be
// v from a different place, such as a slice.
func checksOther(call *ssa.Call, use ssa.Instruction, v ssa.Value) bool {
	return engine.AnyInstr(call.Parent(), func(instr ssa.Instruction) bool {
		test, ok := instr.(*ssa.BinOp)
		return ok && engine.IsNilConst(test.Y) && types.Identical(test.X.Type(), v.Type()) && !holds(test.X, v) &&
			engine.MayPrecede(call, test, nil) && engine.MayPrecede(test, use, call)
	})
}

// firstNilUse returns the instruction, and its position, that panics if v is nil, and that a path from call reaches without a
// blocked edge. pos is not valid if there is none.
func firstNilUse(c *inspect.Checker, call *ssa.Call, v ssa.Value, blocked func(from, to *ssa.BasicBlock) bool) (use ssa.Instruction, pos token.Pos) {
	for _, b := range call.Parent().Blocks {
		for _, instr := range b.Instrs {
			pos := panicsOnNil(instr, v).pos
			if load, ok := instr.(*ssa.UnOp); ok && load.Op == token.MUL && holds(load.X, v) {
				pos = load.Pos()
			}
			if use, ok := instr.(ssa.CallInstruction); ok && pos.IsValid() && !readsReceiver(use.Common()) {
				continue
			}
			if pos.IsValid() && !dependsOnOther(instr, call, v) && reachesDecided(c.Outcomes(), call, instr, stopsNil(c.Outcomes(), call, v), blocked) &&
				hasNilRun(c.Outcomes(), call, instr, v, blocked) {
				return instr, pos
			}
		}
	}
	return nil, token.NoPos
}

// stopsNil returns a function that reports whether an instruction gives v again, examines it, or ends the run.
func stopsNil(outcomes *outcome.Results, call *ssa.Call, v ssa.Value) func(ssa.Instruction) bool {
	return func(instr ssa.Instruction) bool {
		return instr == call || examinesValue(instr, v) || outcomes.Ends(instr)
	}
}

// hasNilRun reports whether a run possibly gets from call to use if the result v of the call is nil. A different variable can show that v is
// not nil:
//
//	size := 0
//	if user != nil {
//		size = user.size
//	}
//	if size > 0 { // false if user is nil
func hasNilRun(outcomes *outcome.Results, call *ssa.Call, use ssa.Instruction, v ssa.Value, blocked func(from, to *ssa.BasicBlock) bool) bool {
	way := outcome.Way{Start: outcome.After(call), Nil: []ssa.Value{v}, Blocked: blocked}
	return outcome.Walk(outcomes, way, struct{}{}, outcome.Steps[struct{}]{Visit: func(instr ssa.Instruction, at struct{}) (struct{}, outcome.Verdict) {
		switch instr {
		case use:
			return at, outcome.Occurs
		case call:
			return at, outcome.Prevented
		}
		if outcomes.Ends(instr) {
			return at, outcome.Prevented
		}
		return at, outcome.Continues
	}}) != nil
}

// reachesDecided is like engine.Reaches, but a step into a block can decide the branch at the end of the block, as
// here:
//
//	if user == nil {
//		err = errNoUser
//	}
//	if err != nil { // true if user is nil
func reachesDecided(outcomes *outcome.Results, a, b ssa.Instruction, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) bool {
	seen := map[inspect.Edge]bool{}
	work := []inspect.Edge{{nil, a.Block()}}
	for start := true; len(work) > 0; start = false {
		step := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[step] {
			continue
		}
		seen[step] = !start
		instrs := step[1].Instrs
		if start {
			instrs = instrs[slices.Index(instrs, a)+1:]
		}
		end := slices.IndexFunc(instrs, func(instr ssa.Instruction) bool { return instr == b || stop(instr) })
		if end >= 0 {
			if instrs[end] == b {
				return true
			}
			continue
		}
		var only *ssa.BasicBlock
		if !start {
			if only = inspect.DecidedStep(step[0], step[1]); only == nil {
				only = decidedNilCheck(outcomes, step[0], step[1])
			}
		}
		for _, next := range step[1].Succs {
			if (only == nil || next == only) && !blocked(step[1], next) {
				work = append(work, inspect.Edge{step[1], next})
			}
		}
	}
	return false
}

// decidedNilCheck returns the block that comes after to on a path from block from, if the branch at the end of to
// compares a value with nil, and the step to block to gives or shows this value. If not, it returns nil.
func decidedNilCheck(outcomes *outcome.Results, from, to *ssa.BasicBlock) *ssa.BasicBlock {
	if len(to.Succs) != 2 {
		return nil
	}
	f, ok := inspect.FactAfter(to, to.Succs[0])
	if !ok || !f.IsNilCheck() {
		return nil
	}
	phi, ok := f.X.(*ssa.Phi)
	if !ok || phi.Block() != to {
		return nil
	}
	value := phi.Edges[slices.Index(to.Preds, from)]
	isNil := engine.IsNilConst(value)
	if shown, ok := inspect.FactAfter(from, to); ok && shown.IsNilCheck() && shown.X == value { // the branch before the step examines the same value
		isNil = shown.Holds
	} else if !isNil && !inspect.IsDefinitelyNonNil(value) && engine.ErrorGlobal(value) == nil && !outcomes.NeverNil(value, from.Instrs[len(from.Instrs)-1]) {
		return nil
	}
	if isNil == f.Holds {
		return to.Succs[0]
	}
	return to.Succs[1]
}

// dependsOnOther reports whether use runs only if a flag of the function is set, or only for a given value of a
// different result of call. Both can show that v is not nil. The same is true for a field of an argument, because call
// can set it:
//
//	config, changed, err := load(name)
//	...
//	if changed {
//		save(config.Name)
//	}
func dependsOnOther(use ssa.Instruction, call *ssa.Call, v ssa.Value) bool {
	depends := false
	engine.VisitConditions(use, func(branch *ssa.If, _ bool) bool {
		if !engine.Dominates(call, branch) {
			return false
		}
		cond := branch.Cond
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond = not.X
		}
		_, depends = cond.(*ssa.Phi)
		depends = depends || usesOther(cond, call, v, map[ssa.Value]bool{})
		return !depends
	})
	return depends
}

// usesOther reports whether cond is calculated from a result of call that is not v or the error, or from a field of an
// argument.
func usesOther(cond ssa.Value, call *ssa.Call, v ssa.Value, seen map[ssa.Value]bool) bool {
	if cond == v || seen[cond] || len(seen) > 50 {
		return false
	}
	seen[cond] = true
	if result, ok := cond.(*ssa.Extract); ok && result.Tuple == call {
		return !inspect.IsError(result.Type())
	}
	if field, ok := cond.(*ssa.FieldAddr); ok {
		args := call.Call.Args
		if call.Call.Signature().Recv() != nil {
			args = args[1:]
		}
		if slices.ContainsFunc(args, func(arg ssa.Value) bool { return engine.Origin(arg) == engine.Origin(field.X) }) {
			return true
		}
	}
	instr, ok := cond.(ssa.Instruction)
	return ok && slices.ContainsFunc(instr.Operands(nil), func(op *ssa.Value) bool { return *op != nil && usesOther(*op, call, v, seen) })
}

// examinesValue reports whether instr gives v to a function that can tell if v is correct, such as a function that
// gives a bool or an error, or that stops the program.
func examinesValue(instr ssa.Instruction, v ssa.Value) bool {
	call, ok := instr.(*ssa.Call)
	if !ok || !slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		if boxed, ok := arg.(*ssa.MakeInterface); ok {
			arg = boxed.X
		}
		return holds(arg, v)
	}) {
		return false
	}
	return givesVerdict(&call.Call) || mayStop(&call.Call)
}

// helpsTest reports whether fn, or a function around it, has a parameter for a test. A panic in a test is only a
// failure of the test.
func helpsTest(fn *ssa.Function) bool {
	for ; fn != nil; fn = fn.Parent() {
		if slices.ContainsFunc(fn.Params, func(p *ssa.Parameter) bool {
			name := inspect.TypeName(p.Type())
			return strings.HasPrefix(name, "testing.") || strings.HasSuffix(name, ".TestingT")
		}) {
			return true
		}
	}
	return false
}

// givesVerdict reports whether the function that call calls has a result that is a bool or an error.
func givesVerdict(call *ssa.CallCommon) bool {
	results := call.Signature().Results()
	for i := range results.Len() {
		if t := results.At(i).Type(); inspect.IsError(t) || inspect.IsBasic(t, types.IsBoolean) {
			return true
		}
	}
	return false
}
