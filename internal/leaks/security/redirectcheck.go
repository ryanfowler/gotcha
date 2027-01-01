package security

import (
	"cmp"
	"fmt"
	"go/constant"
	"go/types"
	"maps"
	"net/url"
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

	readers map[textPlace][]ssa.Instruction // see readersOf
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
				results := successfulResults(fn.Signature, result)
				if results == nil {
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

// successfulResults returns the results of a call of a function with signature. It returns nil if a bool is false, or if an
// error is possibly not nil, because the function then refuses the text.
func successfulResults(signature *types.Signature, result any) []any {
	results, ok := result.([]any)
	if !ok {
		results = []any{result}
	}
	if len(results) != signature.Results().Len() || slices.Contains(results, any(false)) {
		return nil
	}
	for i, result := range results {
		if inspect.IsError(signature.Results().At(i).Type()) && result != any(nilValue{}) {
			return nil
		}
	}
	return results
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
	checkHosts(c, isRedirect, report.RuleWeakRedirectCheck, redirectCheckTitle)
	reported := make(map[any]bool) // the functions with a check, and the redirects with a check in the same function
	c.EachNamedCall(func(fn *ssa.Function, source *ssa.Call, name string) {
		callee := engine.CalleeOf(&source.Call)
		if fact := checks.of(callee); !redirectFlow.gives.HasFunc(callee) && (fact == nil || fact.Param != facts.RedirectOfRequest) {
			return
		}
		if isForTests(c, fn, source.Pos()) || followsSameText(source, name) {
			return
		}
		examineRedirects(c, checks, source, reported)
	})
}

// examineRedirects runs the code after source, which gives a text of a request. If this code keeps the text for a later
// request, examineRedirects also runs the code that reads it.
func examineRedirects(c *inspect.Checker, checks *redirectChecks, source *ssa.Call, reported map[any]bool) {
	run := remember(func(address string) redirectRun { return checks.runAfter(source, address) })
	for _, key := range run(ownAddress).keys() {
		place, kept := key.(textPlace)
		if !kept {
			hidden := acceptedAddress(func(address string) bool { return run(address).targets[key].at != nil })
			if hidden != "" && run(otherAddress).complete && run(hidden).complete {
				reportRedirectCheck(c, reported, source, run(hidden).targets[key], nil)
			}
			continue
		}
		for _, reader := range checks.readersOf(c, place) {
			later := remember(func(address string) redirectRun {
				if target := run(address).targets[key]; target.at != nil {
					return checks.runAfterRead(reader, place, target.text, address)
				}
				return redirectRun{complete: true}
			})
			for _, redirect := range later(ownAddress).keys() {
				hidden := acceptedAddress(func(address string) bool { return later(address).targets[redirect].at != nil })
				if _, kept := redirect.(textPlace); kept || hidden == "" || !run(otherAddress).complete || !run(hidden).complete ||
					!later(otherAddress).complete || !later(hidden).complete {
					continue
				}
				target := later(hidden).targets[redirect]
				target.check = cmp.Or(target.check, run(hidden).targets[key].check)
				reportRedirectCheck(c, reported, source, target, run(hidden).targets[key].at)
			}
		}
	}
}

const redirectCheckTitle = "a client can select a different website as the target of this redirect"

// remember returns run, but calls it only once for each address.
func remember(run func(address string) redirectRun) func(address string) redirectRun {
	runs := make(map[string]redirectRun)
	return func(address string) redirectRun {
		result, ok := runs[address]
		if !ok {
			result = run(address)
			runs[address] = result
		}
		return result
	}
}

// reportRedirectCheck reports the check of target. store, if it is not nil, keeps the address for a later request.
func reportRedirectCheck(c *inspect.Checker, reported map[any]bool, source *ssa.Call, target redirectTarget, store ssa.Instruction) {
	var place any = target.at
	who := "the check"
	if target.check != nil {
		place, who = target.check, target.check.Name()
	}
	if reported[place] {
		return
	}
	reported[place] = true
	hidden := target.text
	text := requestTextName(source)
	if !redirectFlow.gives.HasFunc(engine.CalleeOf(&source.Call)) {
		text = "a text of the request"
	}
	why := "a browser reads // as the start of the name of a server"
	if hidden != hiddenAddresses[0] {
		why = "a browser reads the backslash as a slash"
	}
	evidence := []report.Evidence{{Pos: source.Pos(), Label: "the text of the request comes from here"}}
	if store != nil {
		evidence = append(evidence, report.Evidence{Pos: store.Pos(), Label: "the code keeps the address for a later request here"})
	}
	fn := target.at.Parent()
	c.Emit(fn, report.RuleWeakRedirectCheck, target.at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		redirectCheckTitle,
		fmt.Sprintf(`%s for %s accepts %s, and %s, so a link to this server can go to a different website; also refuse an address whose second character is / or \`,
			who, text, hidden, why),
		append(evidence, report.Evidence{Pos: target.at.Pos(), Label: "the redirect goes to " + hidden, Kind: report.StepConflict}))
}

// followsSameText reports whether an earlier call gives the same text as source, as in a second r.FormValue("next").
func followsSameText(source *ssa.Call, name string) bool {
	return engine.AnyInstr(source.Parent(), func(instr ssa.Instruction) bool {
		return instr != ssa.Instruction(source) && givesSameText(instr, source, name) && engine.Dominates(instr, source)
	})
}

func givesSameText(instr ssa.Instruction, source *ssa.Call, name string) bool {
	call, ok := instr.(*ssa.Call)
	return ok && (call == source || inspect.CalleeName(call) == name && inspect.ConstantKey(call) != "" && inspect.ConstantKey(call) == inspect.ConstantKey(source))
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
	return sendsRedirect.HasFunc(callee) || setsHeader.HasFunc(callee) && strings.EqualFold(inspect.ConstantKey(call), "Location")
}

// redirectRun is what the code after a source does with an address.
type redirectRun struct {
	complete bool
	// targets has what gets the address without a change: the redirects (*ssa.Call), and each textPlace that keeps it.
	targets map[any]redirectTarget
}

// keys returns the keys of the targets in the order of the source code. One call in a helper can keep the address in different cookies;
// they are in the order of their names.
func (r redirectRun) keys() []any {
	cookie := func(key any) string {
		place, _ := key.(textPlace)
		return place.cookie
	}
	return slices.SortedFunc(maps.Keys(r.targets), func(a, b any) int {
		return cmp.Or(cmp.Compare(r.targets[a].at.Pos(), r.targets[b].at.Pos()), cmp.Compare(cookie(a), cookie(b)))
	})
}

type redirectTarget struct {
	at    ssa.Instruction
	check *types.Func // the last function with an incomplete check that got the address before, or nil
	text  string      // the address, or the text from which a different function gets it
}

// A textPlace is a place where the code keeps a text for a later request: a field, or a cookie.
type textPlace struct {
	field  *types.Var
	cookie string
}

// runAfter runs the code after source, if source gives address.
func (r *redirectChecks) runAfter(source *ssa.Call, address string) redirectRun {
	callee := engine.CalleeOf(&source.Call)
	helper := r.of(callee)
	var check *types.Func
	run := r.newRun(func(call *ssa.Call) (any, bool) {
		if helper != nil && call == source {
			check = callee.Origin()
			return resultOfCheck(callee.Signature(), address, address == ownAddress || address == helper.Accepts), true
		}
		return textOfRequest(call, source, address)
	})
	return r.targetsOf(run, source, address, &check)
}

// runAfterRead runs the code after reader, which gets text from place. A redirect must go to address.
func (r *redirectChecks) runAfterRead(reader ssa.Instruction, place textPlace, text, address string) redirectRun {
	run := r.newRun(func(call *ssa.Call) (any, bool) {
		if place.cookie == "" || cookieOf(call) != place.cookie {
			return nil, false
		}
		results, several := call.Type().(*types.Tuple)
		switch {
		case !several:
			return text, true
		case inspect.IsString(results.At(0).Type()):
			return []any{text, nilValue{}}, true
		}
		return []any{unknown{}, nilValue{}}, true
	})
	run.read = func(v ssa.Value) (any, bool) {
		field, object := readField(v)
		if field == nil || field != place.field && (place.cookie == "" || !isCookieValue(field) || cookieOf(resultOf(object)) != place.cookie) {
			return nil, false
		}
		return text, true
	}
	return r.targetsOf(run, reader, address, new(*types.Func))
}

// targetsOf does run from start, and collects the targets. check is the last function that got the address.
func (r *redirectChecks) targetsOf(run *textRun, start ssa.Instruction, address string, check **types.Func) redirectRun {
	targets := make(map[any]redirectTarget)
	add := func(key any, at ssa.Instruction, text string) {
		if _, known := targets[key]; !known {
			targets[key] = redirectTarget{at, *check, text}
		}
	}
	run.visit = func(call *ssa.Call, args []any) {
		callee := engine.CalleeOf(&call.Call)
		if isRedirect(call) {
			if slices.Contains(args, any(address)) {
				add(call, call, address)
			}
		} else if fact := r.of(callee); fact != nil && fact.Param != facts.RedirectOfRequest && checkedArgument(callee, args, fact) == any(address) {
			*check = callee.Origin()
		} else if callee != nil && callee.FullName() == ginSetCookie && len(args) > 2 && args[2] == any(address) {
			if name, ok := args[1].(string); ok {
				add(textPlace{cookie: name}, call, address)
			}
		}
	}
	run.write = func(addr *ssa.FieldAddr, value any) {
		text, ok := value.(string)
		if !ok || text != address && text != url.QueryEscape(address) && text != url.PathEscape(address) {
			return
		}
		field, ok := engine.FieldVar(addr)
		switch {
		case !ok:
		case isOfProject(r.pass, field):
			add(textPlace{field: field}, addr, text)
		case isCookieValue(field):
			if name := nameOfCookie(addr.X); name != "" {
				add(textPlace{cookie: name}, addr, text)
			}
		}
	}
	run.from(start)
	return redirectRun{run.complete(), targets}
}

// isOfProject reports whether field is in a type of the project of pass. Different code uses a type such as url.URL for
// many purposes.
func isOfProject(pass *analysis.Pass, field *types.Var) bool {
	pkg := field.Pkg()
	return pkg == pass.Pkg || pkg != nil && pass.Module != nil && pass.Module.Path != "" && strings.HasPrefix(pkg.Path()+"/", pass.Module.Path+"/")
}

// isCookieValue reports whether field is the field Value of a cookie.
func isCookieValue(field *types.Var) bool {
	return field.Name() == "Value" && field.Pkg() != nil && writesHeaders(field.Pkg().Path())
}

// nameOfCookie returns the constant name of the cookie that a function makes at address, or "" if it is not known.
func nameOfCookie(address ssa.Value) (name string) {
	made, ok := address.(*ssa.Alloc)
	if !ok {
		return ""
	}
	for _, ref := range *made.Referrers() {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		if field, ok := engine.FieldVar(addr); !ok || field.Name() != "Name" {
			continue
		}
		for _, use := range *addr.Referrers() {
			if store, ok := use.(*ssa.Store); ok {
				text, constant := inspect.StringConst(store.Val)
				if !constant || name != "" && name != text {
					return ""
				}
				name = text
			}
		}
	}
	return name
}

// cookieOf returns the constant name of the cookie that call reads, or "".
func cookieOf(call *ssa.Call) string {
	if call == nil || !readsCookie.HasFunc(engine.CalleeOf(&call.Call)) {
		return ""
	}
	return inspect.ConstantKey(call)
}

// resultOf returns the call whose result v is, or nil.
func resultOf(v ssa.Value) *ssa.Call {
	v = engine.Origin(v)
	if result, ok := v.(*ssa.Extract); ok {
		v = result.Tuple
	}
	call, _ := v.(*ssa.Call)
	return call
}

// readField returns the field that v reads, and the object with this field. The field is nil if v is something else.
func readField(v ssa.Value) (field *types.Var, object ssa.Value) {
	switch x := v.(type) {
	case *ssa.FieldAddr:
		field, _ = engine.FieldVar(x)
		return field, x.X
	case *ssa.Field:
		return x.X.Type().Underlying().(*types.Struct).Field(x.Field), x.X
	}
	return nil, nil
}

// readersOf returns the instructions that read place, at most one for each function. A call of a function that reads place
// is also such an instruction, because the function possibly returns the text. readersOf ignores the functions for
// tests, and the functions that also change the field.
func (r *redirectChecks) readersOf(c *inspect.Checker, place textPlace) []ssa.Instruction {
	if r.readers == nil {
		r.readers = make(map[textPlace][]ssa.Instruction)
		for _, fn := range c.Prog.Funcs {
			if !isForTests(c, fn, fn.Pos()) {
				r.addReaders(fn)
			}
		}
		direct := make(map[*ssa.Function][]textPlace)
		for place, readers := range r.readers {
			for _, reader := range readers {
				direct[reader.Parent()] = append(direct[reader.Parent()], place)
			}
		}
		c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
			places := direct[call.Call.StaticCallee()]
			if len(places) == 0 || isForTests(c, fn, call.Pos()) {
				return
			}
			for _, place := range places {
				known := slices.ContainsFunc(r.readers[place], func(reader ssa.Instruction) bool { return reader.Parent() == fn })
				if !known && !changesPlace(fn, place) {
					r.readers[place] = append(r.readers[place], call)
				}
			}
		})
	}
	return r.readers[place]
}

func (r *redirectChecks) addReaders(fn *ssa.Function) {
	first := make(map[textPlace]ssa.Instruction)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			var place textPlace
			if call, ok := instr.(*ssa.Call); ok {
				place.cookie = cookieOf(call)
			} else if v, ok := instr.(ssa.Value); ok {
				place.field, _ = readField(v)
				if place.field != nil && (!inspect.IsString(place.field.Type()) || !isOfProject(r.pass, place.field)) {
					place.field = nil
				}
			}
			if place == (textPlace{}) {
				continue
			}
			if first[place] == nil {
				first[place] = instr
			}
		}
	}
	for place, instr := range first {
		if !changesPlace(fn, place) {
			r.readers[place] = append(r.readers[place], instr)
		}
	}
}

// changesPlace reports whether fn stores something in the field of place.
func changesPlace(fn *ssa.Function, place textPlace) bool {
	return place.field != nil && engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return false
		}
		addr, ok := store.Addr.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		field, ok := engine.FieldVar(addr)
		return ok && field == place.field
	})
}
