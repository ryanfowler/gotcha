package security

import (
	"fmt"
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const (
	ownAddress   = "/home"
	otherAddress = "https://evil.example/"
)

// hiddenAddresses are addresses of a different website that look like a path. A browser reads a backslash as a slash.
var hiddenAddresses = []string{"//evil.example", `/\evil.example`}

// RedirectAnalyzer finds the functions that examine the address of a redirect, but accept a different website:
//
//	func safeNext(next string) string {
//		if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
//			return "/"
//		}
//		return next // also for /\evil.example
//	}
//
// It exports a fact for each of them, so that the rule also knows the functions of other packages.
var RedirectAnalyzer = &analysis.Analyzer{
	Name:       "gotcharedirects",
	Doc:        "finds the functions with an incomplete check of the address of a redirect",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.RedirectCheck)},
	ResultType: reflect.TypeFor[*redirectChecks](),
	Run: func(pass *analysis.Pass) (any, error) {
		r := &redirectChecks{pass: pass, known: make(map[*types.Func]*facts.RedirectCheck)}
		for _, fn := range pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs {
			obj, ok := fn.Object().(*types.Func)
			if !ok || !namesSlash(fn) {
				continue
			}
			if fact := r.examine(fn); fact != nil {
				r.known[obj.Origin()] = fact
				pass.ExportObjectFact(obj.Origin(), fact)
			}
		}
		return r, nil
	},
}

// redirectChecks tells which functions have an incomplete check of an address.
type redirectChecks struct {
	pass  *analysis.Pass
	known map[*types.Func]*facts.RedirectCheck // the functions of this package
}

// namesSlash reports whether fn compares something with a slash.
func namesSlash(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		for _, operand := range instr.Operands(nil) {
			if text, ok := inspect.StringConst(*operand); ok && text == "/" {
				return true
			}
			if number, ok := inspect.IntConst(*operand); ok && number == '/' {
				return true
			}
		}
		return false
	})
}

// examine returns the fact for fn, or nil.
func (r *redirectChecks) examine(fn *ssa.Function) *facts.RedirectCheck {
	answer := answerOf(fn.Signature)
	if answer < 0 {
		return nil
	}
	receivers := len(fn.Params) - fn.Signature.Params().Len()
	for i, param := range fn.Params[receivers:] {
		if !inspect.IsString(param.Type()) {
			continue
		}
		accepts := func(address string) bool {
			run := r.newRun(nil)
			args := make([]any, len(fn.Params))
			for i := range args {
				args[i] = unknown{}
			}
			args[receivers+i] = address
			return slices.ContainsFunc(run.call(fn, args, 0), func(result any) bool {
				results, ok := result.([]any)
				if !ok {
					results = []any{result}
				}
				if answer >= len(results) || slices.Contains(results, any(failure{})) || slices.Contains(results, any(false)) {
					return false
				}
				return results[answer] == any(address) || results[answer] == any(true)
			}) || !run.complete()
		}
		if hidden := acceptedAddress(accepts); hidden != "" {
			return &facts.RedirectCheck{Param: i, Accepts: hidden}
		}
	}
	return nil
}

// acceptedAddress returns the address of a different website that a check accepts, or "". It is also "" if accepts is not a
// check of an address.
func acceptedAddress(accepts func(address string) bool) string {
	if !accepts(ownAddress) || accepts(otherAddress) {
		return ""
	}
	for _, hidden := range hiddenAddresses {
		if accepts(hidden) {
			return hidden
		}
	}
	return ""
}

// answerOf returns the index of the result with which a function possibly tells that an address is correct: the address
// itself, or a bool. It returns -1 if there is no such result.
func answerOf(signature *types.Signature) int {
	for i := range signature.Results().Len() {
		if t := signature.Results().At(i).Type(); inspect.IsString(t) || inspect.IsBasic(t, types.IsBoolean) {
			return i
		}
	}
	return -1
}

// of returns the fact for fn, or nil.
func (r *redirectChecks) of(fn *types.Func) *facts.RedirectCheck {
	if fn == nil || fn.Pkg() == nil {
		return nil
	}
	fn = fn.Origin()
	if fn.Pkg() == r.pass.Pkg {
		return r.known[fn]
	}
	if fact := new(facts.RedirectCheck); r.pass.ImportObjectFact(fn, fact) {
		return fact
	}
	return nil
}

// newRun returns a run that knows the checks of other packages. give, if it is not nil, has the results of other calls.
func (r *redirectChecks) newRun(give func(call *ssa.Call) (any, bool)) *textRun {
	return &textRun{steps: maxRunSteps, give: func(call *ssa.Call, args []any) (any, bool) {
		if give != nil {
			if result, ok := give(call); ok {
				return result, true
			}
		}
		callee := engine.CalleeOf(&call.Call)
		if callee == nil || callee.Pkg() == r.pass.Pkg {
			return nil, false
		}
		fact := r.of(callee)
		if fact == nil {
			return nil, false
		}
		address, ok := checkedArgument(call, args, fact).(string)
		if !ok {
			return nil, false
		}
		return resultOfCheck(callee.Signature(), address, address == ownAddress || address == fact.Accepts), true
	}}
}

// checkedArgument returns the value of the argument that call gives to the check of fact.
func checkedArgument(call *ssa.Call, args []any, fact *facts.RedirectCheck) any {
	i := fact.Param
	if !call.Call.IsInvoke() && call.Call.Signature().Recv() != nil {
		i++
	}
	if i >= len(args) {
		return unknown{}
	}
	return args[i]
}

// resultOfCheck returns the results of a function with a check that accepts or refuses address.
func resultOfCheck(signature *types.Signature, address string, accepted bool) any {
	var results []any
	for i := range signature.Results().Len() {
		t := signature.Results().At(i).Type()
		var result any = unknown{}
		switch {
		case inspect.IsString(t) && accepted:
			result = address
		case inspect.IsString(t):
			result = "/"
		case inspect.IsBasic(t, types.IsBoolean):
			result = accepted
		case inspect.IsError(t) && accepted:
			result = nilValue{}
		case inspect.IsError(t):
			result = failure{}
		}
		results = append(results, result)
	}
	if len(results) == 1 {
		return results[0]
	}
	return results
}

// CheckRedirectChecks reports the checks of the address of a redirect that accept a different website:
//
//	next := r.FormValue("next")
//	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") {
//		http.Redirect(w, r, next, http.StatusFound) // also to /\evil.example
//	}
//
// The rule runs the code with some addresses. The code must accept a path, refuse a complete address, and then send the
// redirect to a hidden address without a change.
func CheckRedirectChecks(c *inspect.Checker) {
	checks := c.Pass.ResultOf[RedirectAnalyzer].(*redirectChecks)
	redirects := false
	c.EachCallIn(func(*ssa.Function, *ssa.Call, string) { redirects = true }, sendsRedirect)
	if !redirects {
		return
	}
	reported := make(map[any]bool) // the functions with a check, and the redirects with a check in the same function
	c.EachCallIn(func(fn *ssa.Function, source *ssa.Call, name string) {
		if isForTests(c, fn, source.Pos()) || followsSameText(source, name) {
			return
		}
		runs := make(map[string]redirectRun)
		run := func(address string) redirectRun {
			result, ok := runs[address]
			if !ok {
				result = checks.redirectsTo(source, name, address)
				runs[address] = result
			}
			return result
		}
		for _, redirect := range run(ownAddress).redirects {
			hidden := acceptedAddress(func(address string) bool { return slices.Contains(run(address).redirects, redirect) })
			if hidden == "" {
				continue
			}
			var place any = redirect
			who := "the check"
			if check := run(hidden).check; check != nil {
				place, who = check, check.Name()
			}
			if reported[place] {
				continue
			}
			reported[place] = true
			reportRedirectCheck(c, fn, source, redirect, hidden, who)
		}
	}, redirectFlow.gives)
}

func reportRedirectCheck(c *inspect.Checker, fn *ssa.Function, source, redirect *ssa.Call, hidden, who string) {
	why := "a browser reads // as the start of the name of a server"
	if hidden != hiddenAddresses[0] {
		why = "a browser reads the backslash as a slash"
	}
	c.Emit(fn, report.RuleWeakRedirectCheck, redirect.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a client can select a different website as the target of this redirect",
		fmt.Sprintf(`%s for %s accepts %s, and %s, so a link to this server can go to a different website; also refuse an address whose second character is / or \`,
			who, requestTextName(source), hidden, why),
		[]report.Evidence{
			{Pos: source.Pos(), Label: "the text of the request comes from here"},
			{Pos: redirect.Pos(), Label: "the redirect goes to " + hidden, Kind: report.StepConflict},
		})
}

// followsSameText reports whether an earlier call gives the same text as source, as in a second r.FormValue("next").
func followsSameText(source *ssa.Call, name string) bool {
	return engine.AnyInstr(source.Parent(), func(instr ssa.Instruction) bool {
		return instr != ssa.Instruction(source) && givesSameText(instr, source, name) && engine.Dominates(instr, source)
	})
}

func givesSameText(instr ssa.Instruction, source *ssa.Call, name string) bool {
	call, ok := instr.(*ssa.Call)
	return ok && (call == source || inspect.CalleeName(call) == name && constantKey(call) != "" && constantKey(call) == constantKey(source))
}

// redirectRun is what the code after a source does with an address.
type redirectRun struct {
	redirects []*ssa.Call // the redirects that go to the address without a change
	check     *types.Func // a function with an incomplete check that gets the address, or nil
}

// redirectsTo runs the code after source, if source gives address.
func (r *redirectChecks) redirectsTo(source *ssa.Call, name, address string) (result redirectRun) {
	run := r.newRun(func(call *ssa.Call) (any, bool) {
		if !givesSameText(call, source, name) {
			return nil, false
		}
		if _, pair := call.Type().(*types.Tuple); pair {
			return []any{address, true}, true
		}
		return address, true
	})
	run.visit = func(call *ssa.Call, args []any) {
		callee := engine.CalleeOf(&call.Call)
		if sendsRedirect.HasFunc(callee) {
			if slices.Contains(args, any(address)) && !slices.Contains(result.redirects, call) {
				result.redirects = append(result.redirects, call)
			}
		} else if fact := r.of(callee); fact != nil && checkedArgument(call, args, fact) == any(address) {
			result.check = callee.Origin()
		}
	}
	block := source.Block()
	env := environment{make(map[ssa.Value]any), make(map[*ssa.BasicBlock]int)}
	run.block(block, slices.Index(block.Instrs, ssa.Instruction(source)), env, 0, func(any) {})
	if !run.complete() {
		return redirectRun{}
	}
	return result
}
