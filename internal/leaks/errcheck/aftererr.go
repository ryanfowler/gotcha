package errcheck

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/outcome"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds code that examines the error of a call, and then uses the nil result of the
// call although the error can be there. The code logs the error and continues:
//
//	resp, err := http.Get(url)
//	if err != nil {
//		log.Println(err)
//	}
//	defer resp.Body.Close()
//
// Or it handles only one error:
//
//	info, err := os.Stat(name)
//	if os.IsNotExist(err) {
//		return false
//	}
//	return !info.IsDir() // panics if the program has no permission

// CheckUsesAfterError reports the uses of a nil result after an error.
func CheckUsesAfterError(c *inspect.Checker) {
	eachNilOnFailure(c, checkUseAfterError)
}

// failedStep is a step of the code after which the error of a call is, or can be, not nil.
type failedStep struct {
	inspect.Edge
	// partial is true if the code examined the error only for one given error, target. match tells
	// if the error is this one.
	partial, match bool
	target         string
}

// Contradicts reports whether s and t have different results for the same error.
func (s failedStep) contradicts(t failedStep) bool {
	return s.partial && t.partial && s.target == t.target && s.match != t.match
}

func checkUseAfterError(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, what string) {
	a := inspect.Acquired(call)
	if a.Value == nil || a.Err == nil {
		return
	}
	success := slices.Concat(inspect.NilCheckEdges(a.Err, true), inspect.NilCheckEdges(a.Value, false))
	steps := failedSteps(a.Err)
	callee := engine.CalleeOf(&call.Call).FullName()
	for _, step := range steps {
		if step.partial && step.match && (neverGives[what] == step.target || givesValueWith[callee] == step.target) {
			continue
		}
		if step.partial && !step.match && onlyGives[callee] == step.target {
			continue
		}
		// The error is not nil, and an earlier check for the same error had the same result.
		blocked := func(from, to *ssa.BasicBlock) bool {
			return slices.Contains(success, inspect.Edge{from, to}) ||
				slices.ContainsFunc(steps, func(s failedStep) bool { return s.Edge == inspect.Edge{from, to} && s.contradicts(step) })
		}
		branch := step.Edge[0].Instrs[len(step.Edge[0].Instrs)-1]
		if !engine.Reaches(call, branch, inspect.Never, blocked) {
			continue
		}
		use := usesNil(c.Outcomes(), step, &a, what)
		if !use.pos.IsValid() || use.deferred && !c.Outcomes().RunsDeferred(use.instr, blocked) {
			continue
		}
		consequence := "this code then panics"
		if use.deferred {
			consequence = "this call then panics when the function returns"
		}
		check := branch.(*ssa.If).Cond.Pos()
		why, label := "this code also runs if the check at "+c.At(check)+" finds an error", "the code examines the error here"
		if step.partial {
			why, label = "the check at "+c.At(check)+" is for only one error", "the code examines only one error here"
		}
		f := c.Emit(fn, report.RuleUseAfterError, use.pos, engine.Frame(fn).RelString(c.Pass.Pkg),
			"the "+what+" is used although the call failed",
			fmt.Sprintf("the %s from %s is nil if the call fails, and %s; %s; do not use it if the error is not nil", what, engine.CalleeOf(&call.Call).Name(), consequence, why),
			[]report.Evidence{
				{Pos: call.Pos(), Label: "the call gives the " + what + " and an error here"},
				{Pos: check, Label: label},
				{Pos: use.pos, Label: "the code uses the " + what + " here", Kind: report.StepConflict},
			})
		if f != nil && use.shown && givesNil(c, &call.Call, what) {
			switch {
			case !c.Outcomes().CouldFail(call):
				f.Confirm(assumesFailure)
			case step.partial && (what != fileInfo && what != response || step.match):
				f.Confirm(assumesOtherError)
			case c.Outcomes().CanStop(call, use.instr) || use.deferred && c.Outcomes().MayExitAfter(use.instr, blocked):
				f.Confirm(assumesReturn)
			default:
				f.Confirm()
			}
		}
		return
	}
}

// assumesOtherError is the assumption about a call whose code does not show which errors it gives. A call of the standard library
// can fail for many reasons.
const assumesOtherError = "The call can fail with an error for which the code continues."

// assumesFailure is the assumption about a call whose code does not show a failure with a reason outside of the program: it possibly
// fails only for other arguments.
const assumesFailure = "The call can fail with these arguments."

// assumesReturn is the assumption about a use after a call that possibly ends the program because of the failure.
const assumesReturn = "The calls between the failure and this use return, and do not end the program."

// neverGives has an error for a kind of result. The calls that give this result never fail with
// this error, although code often examines it:
//
//	rows, err := db.Query(query)
//	if err != nil && err != sql.ErrNoRows { // only Scan of a single row gives ErrNoRows
//		return err
//	}
var neverGives = map[string]string{
	"result set": "ErrNoRows",
	fileInfo:     "ErrExist",
}

// onlyGives has the only error of a function. If the error is not this one, the call did not fail:
//
//	cookie, err := r.Cookie("session")
//	if errors.Is(err, http.ErrNoCookie) {
//		return ""
//	}
//	return cookie.Value
var onlyGives = map[string]string{"(*net/http.Request).Cookie": "ErrNoCookie"}

// givesValueWith has an error with which a function also gives a value that works, as its documentation tells:
//
//	archive, err := zip.OpenReader(name)
//	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
//		return err
//	}
//	defer archive.Close()
var givesValueWith = map[string]string{"archive/zip.OpenReader": "ErrInsecurePath"}

// failedSteps returns the steps after which err is, or can be, not nil.
func failedSteps(err ssa.Value) []failedStep {
	var steps []failedStep
	for _, e := range inspect.NilCheckEdges(err, false) {
		steps = append(steps, failedStep{Edge: e})
	}
	for _, v := range inspect.LoadsOf(err) {
		for _, ref := range *v.Referrers() {
			var test ssa.Value
			var target string
			same := true // whether test is true for the target
			switch x := ref.(type) {
			case *ssa.Call:
				if callee := engine.CalleeOf(&x.Call); callee != nil && len(x.Call.Args) > 0 && x.Call.Args[0] == v && examinesOneError[callee.FullName()] {
					test, target = x, targetOf(callee.FullName(), x.Call.Args[1:])
				}
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					test, target, same = x, targetOf("==", []ssa.Value{x.X, x.Y}), x.Op == token.EQL
				}
			}
			if target != "" {
				for _, match := range []bool{false, true} {
					for _, e := range inspect.BoolEdges(test, match == same) {
						steps = append(steps, failedStep{e, true, match, target})
					}
				}
			}
		}
	}
	return steps
}

// targetOf returns a name for the error that a check looks for, or "" if it is not known. The
// error can then also be nil, as in err == want. args can also have the error that the code
// examines. Two packages usually have the same name for the same error, so the name is without the
// package.
func targetOf(check string, args []ssa.Value) string {
	switch check {
	case "os.IsNotExist":
		return "ErrNotExist"
	case "os.IsExist":
		return "ErrExist"
	case "os.IsPermission":
		return "ErrPermission"
	case "os.IsTimeout":
		return "ErrDeadlineExceeded"
	}
	for _, arg := range args {
		if global := engine.ErrorGlobal(arg); global != nil {
			return global.Name()
		}
	}
	return ""
}

// examinesOneError holds the functions that report whether an error is a given one.
var examinesOneError = map[string]bool{
	"os.IsNotExist": true, "os.IsExist": true, "os.IsPermission": true, "os.IsTimeout": true, "errors.Is": true,
}

// stopsByName matches the names of functions that often do not return, although the code does not
// show it, for example because a logger calls a function in a field.
var stopsByName = inspect.NameWords{Starts: inspect.Words("must check handle assert"), Contains: inspect.Words("fatal panic exit abort fail"), Ends: inspect.Words("die")}

// usesNil returns the code that panics because the result of a is nil, if the
// code always continues from step to it.
//
// If a check examined only one error, other code can still examine the error, as in
// require.NoError(t, err).
func usesNil(outcomes *outcome.Results, step failedStep, a *inspect.Acquisition, what string) nilUse {
	b := step.Edge[1]
	if len(b.Instrs) == 0 || inspect.UnreachableBlock(b) {
		return nilUse{}
	}
	isOther := func(cond ssa.Value) bool { // the code has the value before the call, so it does not tell about the failure
		return !inspect.DependsOn(cond, func(v ssa.Value) bool {
			switch x := v.(type) {
			case *ssa.Call, *ssa.Phi:
				return x == ssa.Value(a.Call) || !engine.Dominates(x.(ssa.Instruction), a.Call)
			case *ssa.UnOp:
				return x.Op == token.MUL && !engine.Dominates(x, a.Call) && isSetAfter(a.Call, x.X)
			case *ssa.Alloc, *ssa.FreeVar:
				return true // other code possibly changes the variable
			}
			return false
		})
	}
	for _, instr := range slices.Concat(b.Instrs[:1], alwaysAfter(b.Instrs[0], isOther)) {
		use := failedUse(outcomes, instr, a.Value)
		if use.pos.IsValid() {
			if what == plainValue && !use.shown {
				continue
			}
			return use
		}
		if call, ok := instr.(ssa.CallInstruction); ok && (mayStop(call.Common()) || step.partial && usesValue(instr, a.Err)) {
			return nilUse{}
		}
		if givesValue(instr, a.Value) {
			return nilUse{} // the function can examine it
		}
	}
	return nilUse{}
}

// isSetAfter reports whether the function sets the variable or the field at addr after call, possibly for an other object.
func isSetAfter(call *ssa.Call, addr ssa.Value) bool {
	return engine.AnyInstr(call.Parent(), func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		if !ok || !engine.MayPrecede(call, store, nil) {
			return false
		}
		switch x := addr.(type) {
		case *ssa.Global:
			return store.Addr == addr
		case *ssa.FieldAddr:
			other, ok := store.Addr.(*ssa.FieldAddr)
			return ok && other.Field == x.Field && types.Identical(other.X.Type(), x.X.Type())
		}
		return types.Identical(store.Addr.Type(), addr.Type())
	})
}

// mayStop reports whether a call possibly does not return after an error.
func mayStop(call *ssa.CallCommon) bool {
	if call.IsInvoke() {
		return stopsByName.Matches(call.Method.Name())
	}
	if _, ok := call.Value.(*ssa.Builtin); ok {
		return false
	}
	callee := call.StaticCallee()
	return callee == nil || stopsByName.Matches(callee.Name()) || len(inspect.StoppingErrors(callee)) > 0
}
