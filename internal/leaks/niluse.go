package leaks

import (
	"go/constant"
	"go/token"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// An error that is nil has no text. The code must not use it to describe a failure:
//
//	resp, err := http.Get(url)
//	if err != nil || resp.StatusCode != http.StatusOK {
//		http.Error(w, err.Error(), http.StatusBadGateway) // panics for a wrong status
//		return
//	}
//	if err := save(resp.Body); err2 != nil {
//		log.Printf("save: %v", err) // writes <nil>, and the real error is lost
//	}
//
// The rule reports a use only if the error is nil on each path, or on the path of one
// condition of the if statement that directly contains the use.

// checkNilUses reports the uses of a nil error in the description of a failure.
func (c *checker) checkNilUses() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			if unreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if call, ok := instr.(ssa.CallInstruction); ok {
					c.checkNilUse(fn, call)
				}
			}
		}
	}
}

// checkNilUse reports call if it uses a nil error.
func (c *checker) checkNilUse(fn *ssa.Function, call ssa.CallInstruction) {
	common := call.Common()
	if common.IsInvoke() && common.Method.Name() == "Error" && isError(common.Value.Type()) {
		if first, other := nilAt(common.Value, call.Block(), true); first != nil {
			c.reportNilUse(fn, call, first, other, "this call of Error panics")
		}
		return
	}
	args := argsOf(common)
	for i, arg := range args {
		if !isError(arg.Type()) {
			continue
		}
		first, other := nilAt(arg, call.Block(), false)
		if first == nil {
			continue
		}
		if wrapsArg(common, i) {
			c.reportNilUse(fn, call, first, other, "the text of the new error then contains %!w(<nil>), and not the cause")
			return
		}
		if lost := otherError(first, other, call.Block()); lost != nil && describesError(common) &&
			!slices.ContainsFunc(args, func(arg ssa.Value) bool { return describes(arg, lost) }) {
			c.reportNilUse(fn, call, first, other, "the message then contains no cause, and the error that is not nil is not in it")
			return
		}
	}
}

// describes reports whether arg is the error err, or the result of a call that gets err, such as
// err.Error().
func describes(arg, err ssa.Value) bool {
	if isError(arg.Type()) && sameError(arg, err) {
		return true
	}
	if call, ok := arg.(*ssa.Call); ok {
		return slices.ContainsFunc(append([]ssa.Value{call.Call.Value}, call.Call.Args...), func(v ssa.Value) bool {
			return isError(v.Type()) && sameError(v, err)
		})
	}
	return false
}

// nilAt returns the check that shows that err is nil in block b. If err is nil only on the path
// of one condition, other is the block that ends with this condition.
//
// Such a condition must show a failure that can occur with a nil error, such as a wrong status.
// Other conditions are often only a second check for the same failure: strconv.Atoi and a number
// below zero, or a result that is nil only together with an error. If the use panics, one given
// status and an empty result are sufficient too.
func nilAt(err ssa.Value, b *ssa.BasicBlock, panics bool) (first *ssa.If, other *ssa.BasicBlock) {
	if first := nilSince(err, b); first != nil {
		if afterTokenCheck(err, b) {
			return nil, nil
		}
		return first, nil
	}
	other, first = nilFrom(err, b)
	if other == nil {
		return nil, nil
	}
	if isFailureBranch(other, blockStart(b), false) {
		return first, other
	}
	if f, ok := factAfter(other, blockStart(b)); ok && panics && (f.isOneStatus() || f.isEmpty()) {
		return first, other
	}
	return nil, nil
}

// isOneStatus reports whether f shows that the status of a response is one given number, such as 404.
func (f fact) isOneStatus() bool {
	test, ok := f.statusTest()
	return ok && f.op == token.EQL && f.holds && test.divisor == "" && !fromCheckingClient(test.resp)
}

// isEmpty reports whether f shows that a slice, a map, or a string has the length 0.
func (f fact) isEmpty() bool {
	call, ok := f.x.(*ssa.Call)
	if !ok || !f.holds {
		return false
	}
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	if !ok || builtin.Name() != "len" {
		return false
	}
	number, ok := f.y.(*ssa.Const)
	if !ok {
		return false
	}
	return f.op == token.EQL && number.Int64() == 0 || f.op == token.LSS && number.Int64() == 1
}

// afterTokenCheck reports whether the condition directly before block b shows that a JSON web token
// is not valid, and err can be the error of the call that gives the token. The JWT libraries always
// give an error for such a token, so the code after this check never runs with a nil error.
func afterTokenCheck(err ssa.Value, b *ssa.BasicBlock) bool {
	b = blockStart(b)
	if len(b.Preds) != 1 {
		return false
	}
	f, ok := factAfter(b.Preds[0], b)
	if !ok || f.y != nil || f.holds {
		return false
	}
	load, ok := f.x.(*ssa.UnOp)
	if !ok {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	field, ok := engine.FieldVar(addr)
	if !ok || field.Name() != "Valid" || field.Pkg() == nil || !strings.Contains(field.Pkg().Path(), "jwt") {
		return false
	}
	parsed, ok := addr.X.(*ssa.Extract)
	source, known := err.(*ssa.Extract)
	return !ok || !known || parsed.Tuple == source.Tuple
}

// otherError returns the error that is not nil according to the condition directly before
// block b, or nil if this condition does not examine an error.
func otherError(first *ssa.If, other, b *ssa.BasicBlock) ssa.Value {
	b = blockStart(b)
	if other == nil && len(b.Preds) == 1 {
		other = b.Preds[0]
	}
	if other == nil || other == first.Block() {
		return nil
	}
	if f, ok := factAfter(other, b); ok && f.isOtherError() {
		return f.x
	}
	return nil
}

// argsOf returns the arguments of call. The elements of a variadic argument are arguments too.
// The result has the value of an argument before its conversion to an interface such as any.
func argsOf(call *ssa.CallCommon) []ssa.Value {
	args := slices.Clone(call.Args)
	if call.Signature().Variadic() && len(args) > 0 {
		last := args[len(args)-1]
		args = args[:len(args)-1]
		if slice, ok := last.(*ssa.Slice); ok {
			args = append(args, elementsOf(slice)...)
		}
	}
	for i, arg := range args {
		switch x := arg.(type) {
		case *ssa.ChangeInterface:
			args[i] = x.X
		case *ssa.MakeInterface:
			args[i] = x.X
		}
	}
	return args
}

// elementsOf returns the elements of the array that slice refers to. It returns nil if they are not
// known, for example because the slice has only a part of the array.
func elementsOf(slice *ssa.Slice) []ssa.Value {
	array, ok := slice.X.(*ssa.Alloc)
	if !ok || slice.Low != nil || slice.High != nil || slice.Max != nil {
		return nil
	}
	elements := make(map[int64]ssa.Value)
	for _, ref := range *array.Referrers() {
		element, ok := ref.(*ssa.IndexAddr)
		if !ok {
			continue
		}
		index, ok := element.Index.(*ssa.Const)
		if !ok {
			return nil
		}
		for _, ref := range *element.Referrers() {
			store, ok := ref.(*ssa.Store)
			if !ok || store.Addr != element || elements[index.Int64()] != nil {
				return nil
			}
			elements[index.Int64()] = store.Val
		}
	}
	list := make([]ssa.Value, len(elements))
	for i := range list {
		if list[i] = elements[int64(i)]; list[i] == nil {
			return nil
		}
	}
	return list
}

// verb matches a verb of a format string, with its flags, width, and precision.
var verb = regexp.MustCompile(`%[-+# 0]*[0-9]*(\.[0-9]*)?([a-zA-Z%])`)

// wrapsArg reports whether call is fmt.Errorf and the verb of its argument i is %w.
func wrapsArg(call *ssa.CallCommon, i int) bool {
	callee := calleeOf(call)
	if !engine.FuncIs(callee, "fmt.Errorf") {
		return false
	}
	k, ok := call.Args[0].(*ssa.Const)
	if !ok || k.Value == nil || k.Value.Kind() != constant.String {
		return false
	}
	format := strings.ReplaceAll(constant.StringVal(k.Value), "%%", "")
	if strings.ContainsAny(format, "*[") { // a verb can use a different argument
		return false
	}
	verbs := verb.FindAllStringSubmatch(format, -1)
	return i > 0 && i <= len(verbs) && verbs[i-1][2] == "w"
}

// errorField matches the names of functions that add an error to a log entry.
var errorField = nameWords{matchCase: true, is: words("Err Error WithErr WithError NamedErr NamedError")}

// describesError reports whether call writes its arguments to a log, or makes an error of them.
func describesError(call *ssa.CallCommon) bool {
	callee := calleeOf(call)
	return callee != nil && (engine.FuncIs(callee, "fmt.Errorf") || writesLog(callee.Name()) || errorField.matches(callee.Name()))
}

func (c *checker) reportNilUse(fn *ssa.Function, use ssa.CallInstruction, first *ssa.If, other *ssa.BasicBlock, effect string) {
	pos := use.Pos()
	when := "this error is always nil here, because the code already examined it at " + c.at(first.Cond.Pos())
	evidence := []report.Evidence{{Pos: first.Cond.Pos(), Label: "the code continues only if this error is nil"}}
	if other != nil {
		condition := conditionPos(other)
		when = "this error is nil if only the condition at " + c.at(condition) + " is true"
		evidence[0].Label = "the code examines the next condition only if this error is nil"
		evidence = append(evidence, report.Evidence{Pos: condition, Label: "this condition leads to the use"})
	}
	c.emit(fn, report.RuleNilUse, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"the code uses a nil error to describe a failure",
		when+"; "+effect,
		append(evidence, report.Evidence{Pos: pos, Label: "the code uses the nil error", Kind: report.StepConflict}))
}
