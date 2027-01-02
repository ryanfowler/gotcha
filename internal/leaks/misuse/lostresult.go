package misuse

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file finds calls that only make a new value, if no code uses the value:
//
//	req.WithContext(ctx) // req keeps its old context

// CheckLostResults reports the calls of such functions, and of append.
func CheckLostResults(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || fn.Name() == "_" {
			continue // code in a function _ only keeps the imports in use
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || inspect.UnreachableBlock(b) {
					continue
				}
				if inspect.IsBuiltin(&call.Call, "append") {
					if losesAppend(c, call) {
						reportLostResult(c, fn, call, "append", "no code reads the slice with the new elements after this, so the elements are lost; return the slice, or store it where the caller can find it")
					}
					continue
				}
				if change := lostQuery(call); change != nil {
					reportLostQuery(c, fn, change)
					continue
				}
				if callee := engine.CalleeOf(&call.Call); callee != nil && !isObserved(call) {
					if effect := effectOfResult(callee); effect != "" && isStatement(c, call) && !changesEvent(call) {
						reportLostResult(c, fn, call, callee.Name(), effect)
					}
				}
			}
		}
	}
}

// lostQuery returns the first change of the map that the call of URL.Query gives, if the code only changes this map:
//
//	u.Query().Set("page", "2") // u does not change
func lostQuery(call *ssa.Call) (change ssa.Instruction) {
	if callee := engine.CalleeOf(&call.Call); !engine.FuncIs(callee, "(*net/url.URL).Query") {
		return nil
	}
	for _, use := range inspect.UsesOfObject(call) {
		switch x := use.(type) {
		case *ssa.MapUpdate:
		case *ssa.Call:
			if callee := engine.CalleeOf(&x.Call); !changesQuery.HasFunc(callee) {
				return nil
			}
		default:
			return nil
		}
		if change == nil || use.Pos() < change.Pos() {
			change = use
		}
	}
	return change
}

func reportLostQuery(c *inspect.Checker, fn *ssa.Function, change ssa.Instruction) {
	f := c.Emit(fn, report.RuleLostResult, change.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the URL does not get this change of its query",
		"Query makes a new map from the text of the URL, and only this map changes; assign the result of its method Encode to the field RawQuery of the URL",
		[]report.Evidence{{Pos: change.Pos(), Label: "only the copy changes here", Kind: report.StepConflict}})
	confirmRun(c, f, change)
}

// changesQuery matches the methods that change a map of query values, and give no result.
var changesQuery = engine.NewFuncSet(map[string]string{"(net/url.Values)": "Set Add Del"})

// isStatement reports whether the source has call as a statement. If not, the code assigns the result to a
// variable that no code reads, and this is seldom a defect.
func isStatement(c *inspect.Checker, call *ssa.Call) bool {
	for i, node := range c.SyntaxAt(call.Pos()) {
		if _, paren := node.(*ast.ParenExpr); paren || i == 0 {
			continue
		}
		_, ok := node.(*ast.ExprStmt)
		return ok
	}
	return false
}

// losesAppend reports whether call appends to a list of other code, or adds an error to a list, and no code
// reads the result. For other lists, this is often only code that the author no longer needs.
func losesAppend(c *inspect.Checker, call *ssa.Call) bool {
	list := call.Call.Args[0]
	if sharesMemory(list) || isAppended(list) || isObserved(call) {
		return false
	}
	t, ok := call.Type().Underlying().(*types.Slice)
	return ok && (fromOutside(list) || inspect.IsError(t.Elem())) && !isBlank(c, call)
}

// fromOutside reports whether a different variable also holds list: the list is a parameter, a field, or an
// element of a map.
func fromOutside(list ssa.Value) bool {
	switch x := list.(type) {
	case *ssa.Parameter, *ssa.Lookup:
		return true
	case *ssa.UnOp:
		_, ok := x.X.(*ssa.FieldAddr)
		return ok && x.Op == token.MUL
	case *ssa.Extract:
		_, ok := x.Tuple.(*ssa.Lookup)
		return ok
	case *ssa.Phi:
		return slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool {
			_, again := edge.(*ssa.Phi)
			return !again && fromOutside(edge)
		})
	}
	return false
}

// isBlank reports whether the source assigns the result of call to _, or the variable that gets the result. The
// author then knows that no code reads it.
func isBlank(c *inspect.Checker, call *ssa.Call) bool {
	syntax := c.Prog.SyntaxOf(call.Parent())
	if syntax == nil {
		return false
	}
	var result types.Object          // the variable that gets the result
	blank := map[types.Object]bool{} // the variables that the code assigns to _
	ast.Inspect(syntax, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, value := range assign.Rhs {
			target, ok := assign.Lhs[i].(*ast.Ident)
			if !ok {
				continue
			}
			if value.Pos() <= call.Pos() && call.Pos() < value.End() {
				if target.Name == "_" {
					blank[nil] = true
				} else {
					result = c.Pass.TypesInfo.ObjectOf(target)
				}
			} else if source, ok := value.(*ast.Ident); ok && target.Name == "_" {
				blank[c.Pass.TypesInfo.ObjectOf(source)] = true
			}
		}
		return true
	})
	return blank[result]
}

// changesEvent reports whether call is a method of a zerolog event that other code can still write to the log.
// Such a method changes the event:
//
//	event.Str(key, value)
//	event.Msg(text)
func changesEvent(call *ssa.Call) bool {
	var event ssa.Value = call
	var next ssa.Instruction // the call that uses event
	for range engine.MaxSteps {
		method, ok := event.(*ssa.Call)
		if !ok {
			return true // for example a parameter
		}
		if event != call && slices.ContainsFunc(*method.Referrers(), func(ref ssa.Instruction) bool {
			_, debug := ref.(*ssa.DebugRef)
			return !debug && ref != next
		}) {
			return true
		}
		next = method
		recv := method.Call.Signature().Recv()
		if recv == nil || !strings.HasSuffix(types.TypeString(recv.Type(), nil), "zerolog.Event") {
			return false
		}
		event = method.Call.Args[0]
	}
	return true
}

// isObserved reports whether code uses v for more than another append to the same variable.
func isObserved(v ssa.Value) bool {
	values := []ssa.Value{v} // v, the phis that merge it, and the results of the appends to its variable
	seen := map[ssa.Value]bool{v: true}
	for i := 0; i < len(values); i++ {
		for _, ref := range *values[i].Referrers() {
			var next ssa.Value
			switch x := ref.(type) {
			case *ssa.DebugRef:
				continue
			case *ssa.Phi:
				next = x
			case *ssa.Call:
				if !inspect.IsBuiltin(&x.Call, "append") || x.Call.Args[0] != values[i] || x.Call.Args[1] == values[i] {
					return true
				}
				next = x
			default:
				return true
			}
			if !seen[next] {
				seen[next] = true
				values = append(values, next)
			}
		}
	}
	return false
}

// isAppended reports whether list is itself the result of an append. The rule reports only the first one.
func isAppended(list ssa.Value) bool {
	call, ok := list.(*ssa.Call)
	return ok && inspect.IsBuiltin(&call.Call, "append")
}

// sharesMemory reports whether an append to list can overwrite elements that other code reads:
//
//	_ = append(list[:i], list[i+1:]...)
func sharesMemory(list ssa.Value) bool {
	switch x := list.(type) {
	case *ssa.Slice:
		return true
	case *ssa.Phi:
		return slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { _, ok := edge.(*ssa.Slice); return ok })
	}
	return false
}

// newValues are functions that do not change their input, and only give a new value. effect tells what is
// lost.
var newValues = []struct {
	calls  engine.FuncSet
	effect string
}{
	{engine.NewFuncSet(map[string]string{"(*net/http.Request)": "WithContext Clone"}), "it gives a new request and does not change the old one, so the request keeps its context; assign the result"},
	{engine.NewFuncSet(map[string]string{"net/http": "MaxBytesReader"}), "it gives a new reader and does not change the old one, so the body has no limit; assign the result to the Body of the request"},
	{engine.NewFuncSet(map[string]string{"(*net/url.URL)": "JoinPath ResolveReference"}), "it gives a new URL and does not change the old one; assign the result"},
	{engine.NewFuncSet(map[string]string{
		"context":                         "WithValue WithoutCancel",
		"google.golang.org/grpc/metadata": "NewOutgoingContext NewIncomingContext AppendToOutgoingContext",
	}), "it gives a new context and does not change the old one, so the value is lost; assign the result"},
	{engine.NewFuncSet(map[string]string{"(time.Time)": "Add AddDate Truncate Round UTC Local In"}), "it gives a new time and does not change the old one; assign the result"},
	{engine.NewFuncSet(map[string]string{"strings bytes": "Trim* Replace ReplaceAll ToLower ToUpper ToTitle Title Repeat Map"}), "it gives a new text and does not change the old one; assign the result"},
	{engine.NewFuncSet(map[string]string{"sort": "Reverse"}), "it gives a new order and does not sort; call sort.Sort with the result"},
	{engine.NewFuncSet(map[string]string{
		"errors":                "New Join",
		"fmt":                   "Errorf",
		"github.com/pkg/errors": "New Errorf Wrap Wrapf WithMessage WithMessagef WithStack",
	}), "it only makes an error, so the caller does not see the failure; return the error"},
	{engine.NewFuncSet(map[string]string{
		"log/slog":           "With",
		"(*log/slog.Logger)": "With WithGroup",
		"(*go.uber.org/zap.Logger) (*go.uber.org/zap.SugaredLogger)": "With Named WithOptions",
	}), "it gives a new logger and does not change the old one, so the log has no such fields; assign the result"},
	{engine.NewFuncSet(map[string]string{
		"github.com/sirupsen/logrus (*github.com/sirupsen/logrus.Logger) (*github.com/sirupsen/logrus.Entry)": "WithField WithFields WithError WithContext WithTime",
	}), "it only makes a log entry and does not write it; call a method such as Error or Info of the result"},
	{engine.NewFuncSet(map[string]string{
		"(*github.com/rs/zerolog.Event)": "*",
		"(*github.com/rs/zerolog.Logger) (github.com/rs/zerolog.Logger) github.com/rs/zerolog/log": "Trace Debug Info Warn Error Err Fatal Panic Log WithLevel",
	}), "it only makes a log event and does not write it; call Msg or Send of the result"},
	{engine.NewFuncSet(map[string]string{
		"(github.com/Masterminds/squirrel.CaseBuilder) (github.com/Masterminds/squirrel.DeleteBuilder) " +
			"(github.com/Masterminds/squirrel.InsertBuilder) (github.com/Masterminds/squirrel.SelectBuilder) " +
			"(github.com/Masterminds/squirrel.UpdateBuilder)": "*",
	}), "it gives a new query and does not change the old one, so the query has no such part; assign the result"},
	{engine.NewFuncSet(map[string]string{
		"(github.com/shopspring/decimal.Decimal)": "Add Sub Mul Div DivRound Mod Neg Abs Round RoundBank RoundUp RoundDown Truncate Floor Ceil",
	}), "it gives a new number and does not change the old one; assign the result"},
}

// effectOfResult returns the text about the lost value if fn only makes a new value. It returns an empty text
// for all other functions.
func effectOfResult(fn *types.Func) string {
	if fn.Signature().Results().Len() != 1 {
		return ""
	}
	name := fn.FullName()
	for _, f := range newValues {
		if !f.calls.Has(name) {
			continue
		}
		// A method of a builder or of an event can also do the work, such as Exec.
		if recv := fn.Signature().Recv(); recv != nil && recv.Pkg() != nil && isBuilder(recv.Type()) && !types.Identical(recv.Type(), fn.Signature().Results().At(0).Type()) {
			return ""
		}
		return f.effect
	}
	return ""
}

// isBuilder reports whether t is a builder of squirrel or an event of zerolog.
func isBuilder(t types.Type) bool {
	path, name := engine.SplitName(inspect.TypeName(t))
	return strings.HasSuffix(path, "squirrel") && strings.HasSuffix(name, "Builder") || strings.HasSuffix(path, "zerolog") && name == "Event"
}

func reportLostResult(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, name, effect string) {
	f := c.Emit(fn, report.RuleLostResult, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code drops the result of "+name+", so the call has no effect",
		fmt.Sprintf("no code uses the result of %s: %s", name, effect),
		[]report.Evidence{{Pos: call.Pos(), Label: "the code drops the result here", Kind: report.StepConflict}})
	if !canDoWork(call) {
		confirmRun(c, f, call)
	}
}

// canDoWork reports whether a call that only makes a value possibly has a different effect. An append writes to the free capacity of
// the list, and other code can read this memory. A function that the call gets, as in strings.Map, can do all things.
func canDoWork(call *ssa.Call) bool {
	return inspect.IsBuiltin(&call.Call, "append") || slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		_, function := arg.Type().Underlying().(*types.Signature)
		return function
	})
}

// confirmRun settles a finding about an instruction whose defect occurs in each run that gets to it. In the default branch of a switch over
// all the constants of a type, other code possibly refuses the other values before.
func confirmRun(c *inspect.Checker, f *claim.Finding, instr ssa.Instruction) {
	if f == nil {
		return
	}
	assumptions, possible := c.Outcomes().Together(instr)
	if other := engine.OtherValue(instr); other != nil {
		assumptions = append(assumptions, "The value can be none of the constants of the type "+other.Obj().Name()+".")
	}
	if possible {
		f.Confirm(assumptions...)
	}
}
