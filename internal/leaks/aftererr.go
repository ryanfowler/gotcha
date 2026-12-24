package leaks

import (
	"fmt"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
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

// checkUsesAfterError reports the uses of a nil result after an error.
func (c *checker) checkUsesAfterError() {
	for _, fn := range c.prog.Funcs {
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				if what := c.nilOnFailure(&call.Call); what != "" {
					c.checkUseAfterError(fn, call, what)
				}
			}
		}
	}
}

// failedStep is a step of the code after which the error of a call is, or can be, not nil.
type failedStep struct {
	edge
	// partial is true if the code examined the error only for one given error, target. match tells
	// if the error is this one.
	partial, match bool
	target         string
}

// contradicts reports whether s and t have different results for the same error.
func (s failedStep) contradicts(t failedStep) bool {
	return s.partial && t.partial && s.target == t.target && s.match != t.match
}

func (c *checker) checkUseAfterError(fn *ssa.Function, call *ssa.Call, what string) {
	a := acquired(call)
	if a.value == nil || a.err == nil {
		return
	}
	success := slices.Concat(nilCheckEdges(a.err, true), nilCheckEdges(a.value, false))
	steps := failedSteps(a.err)
	for _, step := range steps {
		if step.partial && step.match && neverGives[what] == step.target {
			continue
		}
		// The error is not nil, and an earlier check for the same error had the same result.
		blocked := func(from, to *ssa.BasicBlock) bool {
			return slices.Contains(success, edge{from, to}) ||
				slices.ContainsFunc(steps, func(s failedStep) bool { return s.edge == edge{from, to} && s.contradicts(step) })
		}
		branch := step.edge[0].Instrs[len(step.edge[0].Instrs)-1]
		if !engine.Reaches(call, branch, func(ssa.Instruction) bool { return false }, blocked) {
			continue
		}
		pos, deferred := c.usesNil(step, &a, what)
		if !pos.IsValid() {
			continue
		}
		consequence := "this code then panics"
		if deferred {
			consequence = "this call then panics when the function returns"
		}
		check := branch.(*ssa.If).Cond.Pos()
		why, label := "this code also runs if the check at "+c.at(check)+" finds an error", "the code examines the error here"
		if step.partial {
			why, label = "the check at "+c.at(check)+" is for only one error", "the code examines only one error here"
		}
		c.emit(fn, report.RuleUseAfterError, pos, engine.Frame(fn).RelString(c.pass.Pkg),
			"the "+what+" is used although the call failed",
			fmt.Sprintf("the %s from %s is nil if the call fails, and %s; %s; do not use it if the error is not nil", what, calleeOf(&call.Call).Name(), consequence, why),
			[]report.Evidence{
				{Pos: call.Pos(), Label: "the call gives the " + what + " and an error here"},
				{Pos: check, Label: label},
				{Pos: pos, Label: "the code uses the " + what + " here", Kind: report.StepConflict},
			})
		return
	}
}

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

// failedSteps returns the steps after which err is, or can be, not nil.
func failedSteps(err ssa.Value) []failedStep {
	var steps []failedStep
	for _, e := range nilCheckEdges(err, false) {
		steps = append(steps, failedStep{edge: e})
	}
	for _, v := range loadsOf(err) {
		for _, ref := range *v.Referrers() {
			var test ssa.Value
			var target string
			same := true // whether test is true for the target
			switch x := ref.(type) {
			case *ssa.Call:
				if callee := calleeOf(&x.Call); callee != nil && len(x.Call.Args) > 0 && x.Call.Args[0] == v && examinesOneError[callee.FullName()] {
					test, target = x, targetOf(callee.FullName(), x.Call.Args[1:])
				}
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					test, target, same = x, targetOf("==", []ssa.Value{x.X, x.Y}), x.Op == token.EQL
				}
			}
			if target != "" {
				for _, match := range []bool{false, true} {
					for _, e := range boolEdges(test, match == same) {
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
		if global := errorGlobal(arg); global != nil {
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
var stopsByName = nameWords{starts: words("must check handle assert"), contains: words("fatal panic exit abort fail"), ends: words("die")}

// usesNil returns the position of the code that panics because the result of a is nil, if the
// code always continues from step to it.
//
// If a check examined only one error, other code can still examine the error, as in
// require.NoError(t, err).
func (c *checker) usesNil(step failedStep, a *acquisition, what string) (pos token.Pos, deferred bool) {
	b := step.edge[1]
	if len(b.Instrs) == 0 || unreachableBlock(b) {
		return token.NoPos, false
	}
	for _, instr := range slices.Concat(b.Instrs[:1], alwaysAfter(b.Instrs[0])) {
		pos, deferred := panicsOnNil(instr, a.value)
		if call, ok := instr.(ssa.CallInstruction); ok {
			if pos.IsValid() && what == plainValue && !readsReceiver(call.Common()) {
				continue
			}
			if !pos.IsValid() && (mayStop(call.Common()) || step.partial && usesValue(instr, a.err)) {
				return token.NoPos, false
			}
		}
		if pos.IsValid() {
			return pos, deferred
		}
		if givesValue(instr, a.value) {
			return token.NoPos, false // the function can examine it
		}
	}
	return token.NoPos, false
}

// mayStop reports whether a call possibly does not return after an error.
func mayStop(call *ssa.CallCommon) bool {
	if call.IsInvoke() {
		return stopsByName.matches(call.Method.Name())
	}
	if _, ok := call.Value.(*ssa.Builtin); ok {
		return false
	}
	callee := call.StaticCallee()
	return callee == nil || stopsByName.matches(callee.Name()) || len(stoppingErrors(callee)) > 0
}
