package security

import (
	"cmp"
	"fmt"
	"go/constant"
	"go/types"
	"maps"
	"reflect"
	"slices"
	"strings"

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
			if !ok || r.known[obj.Origin()] != nil {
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

// RedirectMayExportFacts reports whether pkg could possibly export a RedirectCheck fact. A different package can call only
// an exported function or method, and examine finds only functions that name a slash.
func RedirectMayExportFacts(pkg *types.Package, info *types.Info) bool {
	if info == nil {
		return true
	}
	slash := false
	for _, value := range info.Types {
		if value.Value != nil && isSlash(value.Value) {
			slash = true
			break
		}
	}
	if !slash {
		return false
	}
	for id, obj := range info.Defs {
		if fn, ok := obj.(*types.Func); ok && id.IsExported() && mayCheckText(fn.Signature()) {
			return true
		}
	}
	return false
}

// isSlash reports whether value is the text "/" or the character '/'.
func isSlash(value constant.Value) bool {
	switch value.Kind() {
	case constant.String:
		return constant.StringVal(value) == "/"
	case constant.Int:
		number, exact := constant.Int64Val(value)
		return exact && number == '/'
	}
	return false
}

// mayCheckText reports whether a function with signature possibly examines a text, or a text of a request, and tells the
// result.
func mayCheckText(signature *types.Signature) bool {
	if answerOf(signature) < 0 {
		return false
	}
	for param := range signature.Params().Variables() {
		if inspect.IsString(param.Type()) || isRequestType(param.Type()) {
			return true
		}
	}
	return false
}

// redirectChecks tells which functions have an incomplete check of an address.
type redirectChecks struct {
	pass  *analysis.Pass
	known map[*types.Func]*facts.RedirectCheck // the functions of this package
}

// namesSlash reports whether fn compares something with a slash.
func namesSlash(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
			value, ok := (*operand).(*ssa.Const)
			return ok && value.Value != nil && isSlash(value.Value)
		})
	})
}

// examine returns the fact for fn, or nil.
func (r *redirectChecks) examine(fn *ssa.Function) *facts.RedirectCheck {
	if !mayCheckText(fn.Signature) || !namesSlash(fn) {
		return nil
	}
	answer := answerOf(fn.Signature)
	// examineWith examines the calls with the address as the argument param, or as the text of the request source.
	examineWith := func(param int, source *ssa.Call) *facts.RedirectCheck {
		complete := true
		hidden := acceptedAddress(func(address string) bool {
			run := r.newRun(nil)
			if source != nil {
				run = r.newRun(func(call *ssa.Call) (any, bool) { return textOfRequest(call, source, address) })
			}
			args := make([]any, len(fn.Params))
			for i := range args {
				args[i] = unknown{}
			}
			if source == nil {
				args[len(args)-fn.Signature.Params().Len()+param] = address
			}
			accepted := slices.ContainsFunc(run.call(fn, args, 0), func(result any) bool {
				results, ok := result.([]any)
				if !ok {
					results = []any{result}
				}
				if answer >= len(results) || slices.Contains(results, any(failure{})) || slices.Contains(results, any(false)) {
					return false
				}
				return results[answer] == any(address) || source == nil && results[answer] == any(true)
			})
			complete = complete && run.complete()
			return accepted
		})
		if hidden == "" || !complete {
			return nil
		}
		return &facts.RedirectCheck{Param: param, Accepts: hidden}
	}
	for i := range fn.Signature.Params().Len() {
		if inspect.IsString(fn.Signature.Params().At(i).Type()) {
			if fact := examineWith(i, nil); fact != nil {
				return fact
			}
		}
	}
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if source, ok := instr.(*ssa.Call); ok && redirectFlow.gives.HasFunc(engine.CalleeOf(&source.Call)) {
				if fact := examineWith(facts.RedirectOfRequest, source); fact != nil {
					return fact
				}
			}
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
		if fact == nil || fact.Param == facts.RedirectOfRequest {
			return nil, false
		}
		address, ok := checkedArgument(callee, args, fact).(string)
		if !ok {
			return nil, false
		}
		return resultOfCheck(callee.Signature(), address, address == ownAddress || address == fact.Accepts), true
	}}
}

// checkedArgument returns the value that a call with args gives to the check of fact, which is in callee.
func checkedArgument(callee *types.Func, args []any, fact *facts.RedirectCheck) any {
	receivers := len(args) - callee.Signature().Params().Len()
	return args[receivers+fact.Param]
}

// resultOfCheck returns the results of a function with a check that accepts or refuses address.
func resultOfCheck(signature *types.Signature, address string, accepted bool) any {
	answer := answerOf(signature)
	var results []any
	for i := range signature.Results().Len() {
		t := signature.Results().At(i).Type()
		var result any = unknown{}
		switch {
		case i == answer && inspect.IsString(t) && accepted:
			result = address
		case i == answer && inspect.IsString(t):
			result = ownAddress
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
	c.EachCallIn(func(_ *ssa.Function, call *ssa.Call, _ string) { redirects = redirects || isRedirect(call) }, sendsRedirect, setsHeader)
	if !redirects {
		return
	}
	reported := make(map[any]bool) // the functions with a check, and the redirects with a check in the same function
	c.EachNamedCall(func(fn *ssa.Function, source *ssa.Call, name string) {
		callee := engine.CalleeOf(&source.Call)
		if fact := checks.of(callee); !redirectFlow.gives.HasFunc(callee) && (fact == nil || fact.Param != facts.RedirectOfRequest) {
			return
		}
		if isForTests(c, fn, source.Pos()) || followsSameText(source, name) {
			return
		}
		runs := make(map[string]redirectRun)
		run := func(address string) redirectRun {
			result, ok := runs[address]
			if !ok {
				result = checks.redirectsTo(source, address)
				runs[address] = result
			}
			return result
		}
		own := run(ownAddress).redirects
		for _, redirect := range slices.SortedFunc(maps.Keys(own), func(a, b *ssa.Call) int { return cmp.Compare(a.Pos(), b.Pos()) }) {
			hidden := acceptedAddress(func(address string) bool {
				_, sent := run(address).redirects[redirect]
				return sent
			})
			if hidden == "" || !run(otherAddress).complete || !run(hidden).complete {
				continue
			}
			var place any = redirect
			who := "the check"
			if check := run(hidden).redirects[redirect]; check != nil {
				place, who = check, check.Name()
			}
			if reported[place] {
				continue
			}
			reported[place] = true
			reportRedirectCheck(c, fn, source, redirect, hidden, who)
		}
	})
}

func reportRedirectCheck(c *inspect.Checker, fn *ssa.Function, source, redirect *ssa.Call, hidden, who string) {
	text := requestTextName(source)
	if !redirectFlow.gives.HasFunc(engine.CalleeOf(&source.Call)) {
		text = "a text of the request"
	}
	why := "a browser reads // as the start of the name of a server"
	if hidden != hiddenAddresses[0] {
		why = "a browser reads the backslash as a slash"
	}
	c.Emit(fn, report.RuleWeakRedirectCheck, redirect.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a client can select a different website as the target of this redirect",
		fmt.Sprintf(`%s for %s accepts %s, and %s, so a link to this server can go to a different website; also refuse an address whose second character is / or \`,
			who, text, hidden, why),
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

// textOfRequest returns the result of call if it gives the same text of the request as source, and this text is address.
func textOfRequest(call, source *ssa.Call, address string) (any, bool) {
	if !givesSameText(call, source, inspect.CalleeName(source)) {
		return nil, false
	}
	if _, pair := call.Type().(*types.Tuple); pair {
		return []any{address, true}, true
	}
	return address, true
}

// isRedirect reports whether call sends a redirect, or sets its address in the header Location.
func isRedirect(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	return sendsRedirect.HasFunc(callee) || setsHeader.HasFunc(callee) && strings.EqualFold(constantKey(call), "Location")
}

// redirectRun is what the code after a source does with an address.
type redirectRun struct {
	complete bool
	// redirects has the redirects that go to the address without a change. The value is the last function with an incomplete
	// check that got the address before, or nil.
	redirects map[*ssa.Call]*types.Func
}

// redirectsTo runs the code after source, if source gives address.
func (r *redirectChecks) redirectsTo(source *ssa.Call, address string) redirectRun {
	redirects := make(map[*ssa.Call]*types.Func)
	var check *types.Func
	callee := engine.CalleeOf(&source.Call)
	helper := r.of(callee)
	run := r.newRun(func(call *ssa.Call) (any, bool) {
		if helper != nil && call == source {
			check = callee.Origin()
			return resultOfCheck(callee.Signature(), address, address == ownAddress || address == helper.Accepts), true
		}
		return textOfRequest(call, source, address)
	})
	run.visit = func(call *ssa.Call, args []any) {
		callee := engine.CalleeOf(&call.Call)
		if isRedirect(call) {
			if _, known := redirects[call]; !known && slices.Contains(args, any(address)) {
				redirects[call] = check
			}
		} else if fact := r.of(callee); fact != nil && fact.Param != facts.RedirectOfRequest && checkedArgument(callee, args, fact) == any(address) {
			check = callee.Origin()
		}
	}
	run.from(source)
	return redirectRun{run.complete(), redirects}
}
