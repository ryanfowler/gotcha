package leaks

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"slices"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/report"
)

// An interface that contains a nil pointer is not nil. A function with the result error can thus
// report a failure when there is none:
//
//	func check(u *user) *fieldError { ...; return nil }
//
//	func save(u *user) error {
//		return check(u) // never equal to nil
//	}

// NilErrorAnalyzer finds the functions that can give a nil pointer of an error type as their last
// result. It exports a fact for each of them, so that the leaks module also knows the functions of
// other packages.
var NilErrorAnalyzer = &analysis.Analyzer{
	Name:       "gotchanilerrors",
	Doc:        "finds the functions that can give a nil pointer of an error type",
	Requires:   []*analysis.Analyzer{engine.Analyzer},
	FactTypes:  []analysis.Fact{new(facts.NilPointerError)},
	ResultType: reflect.TypeFor[nilErrors](),
	Run: func(pass *analysis.Pass) (any, error) {
		n := nilErrors{pass, map[*ssa.Function]*facts.NilPointerError{}}
		funcs := pass.ResultOf[engine.Analyzer].(*engine.Program).Funcs
		// The result of a function can come from other functions, which can also call it. Thus the
		// search continues until no function's fact widens (nil -> conditional -> unconditional).
		for changed := true; changed; {
			changed = false
			for _, fn := range funcs {
				prev := n.known[fn]
				if prev != nil && prev.OnlyFor == "" {
					continue
				}
				gives := n.returnsNil(fn)
				if gives == nil {
					continue
				}
				if prev != nil {
					if *prev == *gives {
						continue
					}
					gives = new(facts.NilPointerError) // monotone widening to unconditional
				}
				n.known[fn], changed = gives, true
			}
		}
		for _, fn := range funcs {
			if gives := n.known[fn]; gives != nil {
				if obj, ok := fn.Object().(*types.Func); ok && obj.Origin() == obj {
					pass.ExportObjectFact(obj, gives)
				}
			}
		}
		return n, nil
	},
}

// nilErrors tells which functions can give a nil pointer of an error type as their last result.
type nilErrors struct {
	pass  *analysis.Pass
	known map[*ssa.Function]*facts.NilPointerError
}

// gives returns nil if fn cannot give a nil pointer.
func (n nilErrors) gives(fn *ssa.Function) *facts.NilPointerError {
	if origin := fn.Origin(); origin != nil {
		fn = origin
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == n.pass.Pkg {
		return n.known[fn]
	}
	gives, ok := n.known[fn]
	if !ok {
		if fact := new(facts.NilPointerError); obj.Pkg() != nil && n.pass.ImportObjectFact(obj.Origin(), fact) {
			gives = fact
		}
		n.known[fn] = gives
	}
	return gives
}

// returnsNil returns nil if no return statement of fn can give a nil pointer of an error type.
func (n nilErrors) returnsNil(fn *ssa.Function) *facts.NilPointerError {
	results := fn.Signature.Results()
	if results.Len() == 0 || !isErrorPointer(results.At(results.Len()-1).Type()) {
		return nil
	}
	var out *facts.NilPointerError
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok || b == fn.Recover {
			continue
		}
		value := engine.ReturnedValue(ret, len(ret.Results)-1)
		if n.source(value, ret, map[ssa.Value]bool{}) == nil {
			continue
		}
		next := facts.NilPointerError{}
		if engine.IsNilConst(value) {
			next = onlyFor(ret)
		}
		if out != nil && *out != next {
			return new(facts.NilPointerError)
		}
		out = &next
	}
	return out
}

// onlyFor returns the constant to which a parameter is equal each time ret runs:
//
//	func newStatus(code Code) *Status {
//		if code == OK {
//			return nil
//		}
func onlyFor(ret *ssa.Return) (out facts.NilPointerError) {
	engine.Conditions(ret, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if !ok || !(compare.Op == token.EQL && holds || compare.Op == token.NEQ && !holds) {
			return
		}
		k, ok := compare.Y.(*ssa.Const)
		if i := slices.IndexFunc(ret.Parent().Params, func(p *ssa.Parameter) bool { return p == compare.X }); ok && i >= 0 && k.Value != nil {
			out = facts.NilPointerError{OnlyFor: k.Value.ExactString(), Param: i}
		}
	})
	return out
}

// isErrorPointer reports whether t is a type that implements error, and can be nil, but is not an
// interface.
func isErrorPointer(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Slice, *types.Map:
		return types.Implements(t, types.Universe.Lookup("error").Type().Underlying().(*types.Interface))
	}
	return false
}

// source returns the value that makes v nil when at runs: the constant nil, or the call of a
// function that can give nil. It returns nil if the code examines v before.
func (n nilErrors) source(v ssa.Value, at ssa.Instruction, seen map[ssa.Value]bool) ssa.Value {
	if seen[v] || examines(at, v) || isDereferenced(v, at) {
		return nil
	}
	switch x := v.(type) {
	case *ssa.Const:
		if x.IsNil() {
			return x
		}
	case *ssa.ChangeType:
		return n.source(x.X, at, seen)
	case *ssa.Phi:
		seen[v] = true
		if n.addsEachPart(x) {
			return nil
		}
		for i, edge := range x.Edges {
			from := x.Block().Preds[i]
			if branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If); ok && from.Succs[0] != from.Succs[1] &&
				examinedBy(branch, from.Succs[0] == x.Block(), edge) {
				continue
			}
			if found := n.source(edge, from.Instrs[len(from.Instrs)-1], seen); found != nil {
				return found
			}
		}
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index == call.Call.Signature().Results().Len()-1 && n.calls(call) && !hasMethodCall(x, at) {
			return call
		}
	case *ssa.Call:
		if n.calls(x) && !hasMethodCall(x, at) {
			return x
		}
	}
	return nil
}

// isDereferenced reports whether the code always reads the value to which v points before at. This read panics for nil, so v
// is not nil at at. A call of a method with a value receiver also does this:
//
//	if list.Len() == 0 { // func (e Error) Len() int
//		list = multierror.Append(list, errInvalid)
//	}
//	return list
func isDereferenced(v ssa.Value, at ssa.Instruction) bool {
	uses := v.Referrers()
	return uses != nil && slices.ContainsFunc(*uses, func(use ssa.Instruction) bool {
		switch x := use.(type) {
		case *ssa.UnOp:
			return x.Op == token.MUL && engine.Dominates(x, at)
		case *ssa.FieldAddr:
			return engine.Dominates(x, at)
		}
		return false
	})
}

// hasMethodCall reports whether the code always calls a method of v before at. Thus the author knows that the function
// gives an error here:
//
//	err := decode(status)
//	err.SetCode(500)
//	return err
func hasMethodCall(v ssa.Value, at ssa.Instruction) bool {
	return slices.ContainsFunc(*v.Referrers(), func(ref ssa.Instruction) bool {
		call, ok := ref.(*ssa.Call)
		return ok && !call.Call.IsInvoke() && call.Call.Signature().Recv() != nil && call.Call.Args[0] == v && engine.Dominates(call, at)
	})
}

// calls reports whether the result of call can be a nil pointer. A function that converts an error
// normally gives nil only for a nil error:
//
//	func wrap(err error) *appError
//
//	if err != nil {
//		return wrap(err) // not nil
//	}
func (n nilErrors) calls(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	if callee == nil {
		return false
	}
	gives := n.gives(callee)
	if gives == nil {
		return false
	}
	if gives.OnlyFor != "" {
		if k, ok := call.Call.Args[gives.Param].(*ssa.Const); ok && k.Value != nil && k.Value.ExactString() != gives.OnlyFor {
			return false
		}
	}
	if examinesReceiver(call) {
		return false
	}
	return !slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		arg = beforeInterface(arg) // the parameter can have the type any
		return (isError(arg.Type()) || isErrorPointer(arg.Type())) && !isUnexamined(arg, call)
	})
}

// examinesReceiver reports whether call runs only for one result of a different method of the same object, which can show
// that there is an error:
//
//	if result.HasErrors() {
//		return result.Errors()
//	}
func examinesReceiver(call *ssa.Call) bool {
	_, on := methodCall(&call.Call)
	if on == nil {
		return false
	}
	found := false
	engine.Conditions(call, func(branch *ssa.If, holds bool) {
		cond := branch.Cond
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond = not.X
		}
		if test, ok := cond.(*ssa.Call); ok {
			_, object := methodCall(&test.Call)
			found = found || object == on
		}
	})
	return found
}

// addsEachPart reports whether each iteration of a loop gives v a value that is not nil, and the loop has at least one
// iteration, so v is not nil after the loop:
//
//	for _, part := range err.(validator.ValidationErrors) {
//		list = append(list, convert(part))
//	}
func (n nilErrors) addsEachPart(v *ssa.Phi) bool {
	header := v.Block()
	branch, ok := header.Instrs[len(header.Instrs)-1].(*ssa.If)
	if !ok || !hasIteration(branch) {
		return false
	}
	loop := false
	for i, edge := range v.Edges {
		if !header.Dominates(header.Preds[i]) {
			continue // the value before the loop
		}
		loop = true
		call, ok := edge.(*ssa.Call)
		if !ok {
			return false
		}
		if isBuiltin(&call.Call, "append") {
			if call.Call.Args[0] != v || engine.IsNilConst(call.Call.Args[1]) {
				return false
			}
		} else if n.calls(call) {
			return false
		}
	}
	return loop
}

// hasIteration reports whether the loop of the branch has at least one iteration. It has one for the parts of an error, or
// if the code runs the loop only for a list or a map with elements.
func hasIteration(loop *ssa.If) bool {
	if compare, ok := loop.Cond.(*ssa.BinOp); ok && compare.Op == token.LSS {
		if length, ok := compare.Y.(*ssa.Call); ok && isBuiltin(&length.Call, "len") {
			list := length.Call.Args[0]
			if isErrorPointer(list.Type()) {
				return true
			}
			if load, ok := list.(*ssa.UnOp); ok {
				if field, ok := load.X.(*ssa.FieldAddr); ok && isErrorPointer(field.X.Type()) {
					return true
				}
			}
		}
	}
	found := false
	engine.Conditions(loop, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		if !ok {
			return
		}
		length, limit := compare.X, compare.Y
		if _, ok := length.(*ssa.Const); ok {
			length, limit = limit, length
		}
		call, ok := length.(*ssa.Call)
		k, ok2 := limit.(*ssa.Const)
		if !ok || !ok2 || !isBuiltin(&call.Call, "len") || k.Value == nil {
			return
		}
		x, y := constant.MakeInt64(0), k.Value
		if length == compare.Y {
			x, y = y, x
		}
		// The condition shows that there is an element, if it has the opposite result for a length of 0.
		found = found || constant.Compare(x, compare.Op, y) != holds
	})
	return found
}

// isUnexamined reports whether err is the error of a call that can succeed, and no condition
// examines it before at runs.
func isUnexamined(err ssa.Value, at ssa.Instruction) bool {
	result := err
	if part, ok := err.(*ssa.Extract); ok {
		result = part.Tuple
	}
	made, ok := result.(*ssa.Call)
	if !ok || examines(at, err) {
		return false
	}
	callee := calleeOf(&made.Call)
	return callee != nil && !makesError.matches(callee.Name())
}

func isBuiltin(call *ssa.CallCommon, name string) bool {
	builtin, ok := call.Value.(*ssa.Builtin)
	return ok && builtin.Name() == name
}

// makesError matches the names of functions that give an error each time.
var makesError = nameWords{starts: words("new wrap with cause join failure"), contains: words("err")}

// examines reports whether at runs only for one result of a condition that uses v, a different
// result of the same call, or a value that a call makes from v, such as its length. The condition can
// also use a variable that the code sets together with v, such as a counter. A condition that shows
// that v is nil does not count.
func examines(at ssa.Instruction, v ssa.Value) bool {
	found := false
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		found = found || examinedBy(branch, holds, v)
	})
	return found
}

// examinedBy reports whether the result holds of branch tells about v, as examines describes.
func examinedBy(branch *ssa.If, holds bool, v ssa.Value) bool {
	result, isResult := v.(*ssa.Extract)
	related := func(x ssa.Value) bool {
		if other, ok := x.(*ssa.Extract); ok && isResult && other.Tuple == result.Tuple {
			return true
		}
		phi, ok := v.(*ssa.Phi)
		counter, ok2 := x.(*ssa.Phi)
		return x == v || ok && (ok2 && phi.Block() == counter.Block() || changesTogether(phi, x))
	}
	operands := []ssa.Value{branch.Cond}
	if compare, ok := branch.Cond.(*ssa.BinOp); ok {
		if (compare.X == v && engine.IsNilConst(compare.Y) || compare.Y == v && engine.IsNilConst(compare.X)) && holds == (compare.Op == token.EQL) {
			return false // v is nil
		}
		operands = []ssa.Value{compare.X, compare.Y}
	}
	return slices.ContainsFunc(operands, func(x ssa.Value) bool {
		call, ok := x.(*ssa.Call)
		return related(x) || ok && slices.ContainsFunc(call.Call.Args, related)
	})
}

// changesTogether reports whether x is the value of a field that the code also sets after v, such as a list that the same
// loop makes:
//
//	for _, name := range names {
//		if part, err := parse(name); err != nil {
//			first = err
//		} else {
//			out.parts = append(out.parts, part)
//		}
//	}
//	if len(out.parts) == 0 {
//		return first
//	}
func changesTogether(v *ssa.Phi, x ssa.Value) bool {
	load, ok := x.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	field, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	fields := field.X.Referrers()
	if fields == nil || !slices.ContainsFunc(v.Block().Preds, v.Block().Dominates) {
		return false // a global variable, or v does not change in a loop
	}
	return slices.ContainsFunc(*fields, func(ref ssa.Instruction) bool {
		other, ok := ref.(*ssa.FieldAddr)
		return ok && other.Field == field.Field && slices.ContainsFunc(*other.Referrers(), func(use ssa.Instruction) bool {
			store, ok := use.(*ssa.Store)
			return ok && store.Addr == other && v.Block().Dominates(store.Block()) && canFollow(store, v.Block().Instrs[0])
		})
	})
}

// canFollow reports whether second can run after first in the same call of their function.
func canFollow(first, second ssa.Instruction) bool {
	return engine.Reaches(first, second, func(ssa.Instruction) bool { return false }, nil)
}

// checkTypedNils reports the errors that are not equal to nil because they contain a nil pointer.
func (c *checker) checkTypedNils() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				boxed, ok := instr.(*ssa.MakeInterface)
				if !ok || !isError(boxed.Type()) || !isErrorPointer(boxed.X.Type()) || unreachableBlock(b) {
					continue
				}
				use := comparedWithNil(fn, boxed, map[ssa.Value]bool{})
				if use == nil || followsFailure(boxed) {
					continue
				}
				if from := c.nilErrors.source(boxed.X, boxed, map[ssa.Value]bool{}); from != nil {
					c.reportTypedNil(fn, boxed, from, use)
				}
			}
		}
	}
}

// followsFailure reports whether at runs only if a different error is not nil. The caller must then see a failure:
//
//	if err != nil {
//		var list ValidationErrors
//		...
//		return list
//	}
func followsFailure(at ssa.Instruction) bool {
	found := false
	engine.Conditions(at, func(branch *ssa.If, holds bool) {
		compare, ok := branch.Cond.(*ssa.BinOp)
		found = found || ok && isError(compare.X.Type()) && engine.IsNilConst(compare.Y) && holds == (compare.Op == token.NEQ)
	})
	return found
}

// comparedWithNil returns the instruction that returns err from fn, or compares it with nil. It
// returns nil if there is none. seen holds the values that the search already visited.
func comparedWithNil(fn *ssa.Function, err ssa.Value, seen map[ssa.Value]bool) ssa.Instruction {
	if seen[err] {
		return nil
	}
	seen[err] = true
	for _, ref := range *err.Referrers() {
		switch x := ref.(type) {
		case *ssa.Return:
			return x
		case *ssa.BinOp:
			if (x.Op == token.EQL || x.Op == token.NEQ) && (engine.IsNilConst(x.X) || engine.IsNilConst(x.Y)) && !onlyAppended(err) {
				return x
			}
		case *ssa.Phi:
			if use := comparedWithNil(fn, x, seen); use != nil {
				return use
			}
		case *ssa.Store:
			for _, b := range fn.Blocks {
				ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
				if ok && b != fn.Recover && slices.ContainsFunc(ret.Results, func(result ssa.Value) bool {
					load, ok := result.(*ssa.UnOp)
					return ok && load.X == x.Addr && lastStore(load) == x
				}) {
					return ret
				}
			}
		}
	}
	return nil
}

// onlyAppended reports whether the code only compares err with nil, and then only adds it to a multierror.Error. The function
// Append ignores a nil pointer of this type, so the comparison has no effect:
//
//	if err = validate(user); err != nil { // func validate(u *user) *multierror.Error
//		all = multierror.Append(all, err)
//	}
//	return all.ErrorOrNil()
func onlyAppended(err ssa.Value) bool {
	boxed, ok := err.(*ssa.MakeInterface)
	if !ok || !engine.TypeIs(boxed.X.Type(), "*github.com/hashicorp/go-multierror.Error") {
		return false
	}
	appended := false
	for _, ref := range *err.Referrers() {
		switch ref.(type) {
		case *ssa.BinOp, *ssa.DebugRef:
			continue
		}
		call := variadicCall(ref)
		if call == nil || calleeName(call) != "github.com/hashicorp/go-multierror.Append" || !onlyGivesValue(call) {
			return false
		}
		appended = true
	}
	return appended
}

// onlyGivesValue reports whether the block of call is the body of an if statement that only changes one variable, which gets
// the result of call.
func onlyGivesValue(call *ssa.Call) bool {
	body := call.Block()
	if len(body.Preds) != 1 || len(body.Succs) != 1 || !slices.Contains(body.Preds[0].Succs, body.Succs[0]) {
		return false
	}
	after := body.Succs[0]
	fromBody, fromTest := slices.Index(after.Preds, body), slices.Index(after.Preds, body.Preds[0])
	for _, instr := range body.Instrs {
		if other, ok := instr.(ssa.CallInstruction); ok && other != ssa.CallInstruction(call) {
			return false
		}
	}
	for _, instr := range after.Instrs {
		phi, ok := instr.(*ssa.Phi)
		if !ok {
			break
		}
		if phi.Edges[fromBody] != ssa.Value(call) && phi.Edges[fromBody] != phi.Edges[fromTest] {
			return false
		}
	}
	return true
}

func (c *checker) reportTypedNil(fn *ssa.Function, boxed *ssa.MakeInterface, from ssa.Value, use ssa.Instruction) {
	kind := types.TypeString(boxed.X.Type(), types.RelativeTo(c.pass.Pkg))
	cause := "the variable can be nil"
	pos := engine.PosOf(boxed)
	if ret, ok := use.(*ssa.Return); ok {
		pos = ret.Pos()
	}
	evidence := []report.Evidence{{Pos: pos, Label: "the error contains the " + kind + " here"}}
	if call, ok := from.(*ssa.Call); ok {
		cause = call.Call.StaticCallee().Name() + " can return nil"
		evidence = slices.Insert(evidence, 0, report.Evidence{Pos: call.Pos(), Label: "this call can give a nil " + kind})
	}
	effect := "the caller sees a failure when there is none"
	if _, ok := use.(*ssa.Return); !ok {
		effect = "a comparison with nil then finds a failure when there is none"
	}
	evidence[len(evidence)-1].Kind = report.StepConflict
	c.emit(fn, report.RuleTypedNil, pos, engine.Frame(fn).RelString(c.pass.Pkg),
		"an error that contains a nil pointer is not equal to nil",
		fmt.Sprintf("%s, and an error that contains a nil %s is not equal to nil, so %s; return nil itself if there is no failure, or use the type error", cause, kind, effect), evidence)
}
