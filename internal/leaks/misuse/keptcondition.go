package misuse

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// addsCondition matches the methods that add a condition to a query, and keepsQuery all the methods that change a
	// query and give the same query as their result.
	addsCondition = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB)": "Where Not Or"})
	keepsQuery    = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB)": "Model Table Where Not Or Joins InnerJoins Preload Select Omit Order Group Having Distinct Unscoped Clauses Limit Offset Scopes"})
	// runsQuery matches the methods that send a query to the database.
	runsQuery = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB)": "Find First Take Last Count Scan Pluck Row Rows Delete Update Updates UpdateColumn UpdateColumns FindInBatches FirstOrInit FirstOrCreate"})
)

// CheckKeptConditions reports the queries of gorm v2 that keep the condition of a different query:
//
//	q := db.Model(&Order{})
//	q.Where("status = ?", "open").Count(&open)
//	q.Where("status = ?", "paid").Count(&paid) // status = 'open' AND status = 'paid'
//
// Where changes q itself, because q is already a query. Only the first method after a plain *gorm.DB, or after a method
// such as Session, starts a new query.
func CheckKeptConditions(c *inspect.Checker) {
	reported := make(map[ssa.Value]bool)
	c.EachNamedCall(func(fn *ssa.Function, next *ssa.Call, name string) {
		if !addsCondition.Has(name) || runOf(next, 0) == nil {
			return
		}
		query := engine.Origin(next.Call.Args[0])
		if reported[query] || !isQuery(query, make(map[ssa.Value]bool)) {
			return
		}
		first := conditionBefore(query, next)
		if first == nil {
			return
		}
		reported[query] = true
		message := "gorm adds the condition from " + c.At(first.Pos()) + " to the shared query, so this query also has it; start each query with a copy, as in q.Session(&gorm.Session{}).Where(...)"
		if first == next {
			message = "gorm adds the condition to the shared query in each run of the loop, so each query also has all the earlier conditions; start each query with a copy, as in q.Session(&gorm.Session{}).Where(...)"
		}
		evidence := []report.Evidence{{Pos: next.Pos(), Label: "this query also has the earlier condition", Kind: report.StepConflict}}
		if first != next {
			evidence = slices.Insert(evidence, 0, report.Evidence{Pos: first.Pos(), Label: "the shared query gets the first condition here"})
		}
		c.Emit(fn, report.RuleKeptCondition, next.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a query of gorm has the condition of a different query", message, evidence)
	})
}

// isQuery reports whether v is always a query that a method already changed. A later method then changes v itself.
func isQuery(v ssa.Value, seen map[ssa.Value]bool) bool {
	v = engine.Origin(v)
	if seen[v] {
		return true
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Phi:
		return !slices.ContainsFunc(x.Edges, func(edge ssa.Value) bool { return !isQuery(edge, seen) })
	case *ssa.Call:
		return keepsQuery.HasFunc(inspect.CalleeOf(&x.Call))
	}
	return false
}

// conditionBefore returns the call that adds a different condition to query, for a query that always runs before next. The
// result is next itself if a loop runs it more than one time for the same query.
func conditionBefore(query ssa.Value, next *ssa.Call) *ssa.Call {
	for _, ref := range *query.Referrers() {
		first, ok := ref.(*ssa.Call)
		if !ok || !addsCondition.HasFunc(inspect.CalleeOf(&first.Call)) || first.Call.Args[0] != query || first.Parent() != next.Parent() {
			continue
		}
		run := runOf(first, 0)
		if run == nil {
			continue
		}
		if first == next {
			if selectsOther(next) && inspect.CanFollow(run, next) && !inspect.CanFollow(next, query.(ssa.Instruction)) {
				return next
			}
			continue
		}
		if engine.Dominates(run, next) && !sameArguments(first, next) {
			return first
		}
	}
	return nil
}

// runOf returns a call that sends the query of the result of call to the database, or nil.
func runOf(call *ssa.Call, depth int) *ssa.Call {
	if depth == engine.MaxSteps {
		return nil
	}
	for _, ref := range *call.Referrers() {
		next, ok := ref.(*ssa.Call)
		if !ok || len(next.Call.Args) == 0 || next.Call.Args[0] != ssa.Value(call) {
			continue
		}
		callee := inspect.CalleeOf(&next.Call)
		if runsQuery.HasFunc(callee) {
			return next
		}
		if keepsQuery.HasFunc(callee) || copiesQuery.HasFunc(callee) {
			if run := runOf(next, depth+1); run != nil {
				return run
			}
		}
	}
	return nil
}

// selectsOther reports whether the condition of call, in a loop, selects different rows in each run. A condition with < or
// > is usually the position in a list, and the earlier positions do not change the result.
func selectsOther(call *ssa.Call) bool {
	args := inspect.ArgsOf(&call.Call)[1:]
	text, known := inspect.StringConst(args[0])
	return known && strings.Contains(text, "=") && !strings.ContainsAny(text, "<>") &&
		slices.ContainsFunc(args[1:], func(arg ssa.Value) bool { return !inspect.IsConst(arg) })
}

// sameArguments reports whether two conditions are equal. The second one then changes nothing. Two reads of the same field
// are equal, as in Where("user = ?", req.User).
func sameArguments(a, b *ssa.Call) bool {
	return slices.EqualFunc(inspect.ArgsOf(&a.Call)[1:], inspect.ArgsOf(&b.Call)[1:], func(x, y ssa.Value) bool {
		x, y = engine.Origin(x), engine.Origin(y)
		first, ok := x.(*ssa.Const)
		second, ok2 := y.(*ssa.Const)
		load, reads := x.(*ssa.UnOp)
		again, reads2 := y.(*ssa.UnOp)
		return x == y || reads && reads2 && inspect.SameStorage(load.X, again.X) || ok && ok2 && first.Value != nil && second.Value != nil && first.Value.ExactString() == second.Value.ExactString()
	})
}
