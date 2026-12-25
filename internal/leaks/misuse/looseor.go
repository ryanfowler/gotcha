package misuse

import (
	"strings"
	"unicode"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const bothGorms = "(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)"

var (
	addsAnd = engine.NewFuncSet(map[string]string{bothGorms: "Where Not"})
	addsOr  = engine.NewFuncSet(map[string]string{bothGorms: "Or"})
)

// CheckLooseOrs reports the alternatives in a query of gorm that a different condition does not limit:
//
//	db.Where("owner = ?", id).Where("name LIKE ?", text).Or("mail LIKE ?", text)
//
// gorm writes no parentheses: owner = 1 AND name LIKE 'a' OR mail LIKE 'a'. The database reads AND before OR, so the
// result also has the rows of other owners. This is also true if the condition for the owner comes after Or.
func CheckLooseOrs(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, or *ssa.Call, name string) {
		if !addsOr.Has(name) {
			return
		}
		first := firstAlternative(or.Call.Args[0], conditionText(or), make(map[ssa.Value]bool))
		if first == nil {
			return // for a second Or, the rule reports the first one
		}
		limit := limitBefore(first.Call.Args[0], make(map[ssa.Value]bool))
		if limit == nil {
			limit = limitAfter(or, make(map[ssa.Value]bool))
		}
		if limit == nil {
			return
		}
		c.Emit(fn, report.RuleLooseOr, or.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a query gives rows that a condition must exclude",
			"the condition at "+c.At(limit.Pos())+" does not limit this alternative, because gorm writes a AND b OR c without parentheses; write the alternatives in one text, as in Where(\"a LIKE ? OR b LIKE ?\", x, x)",
			[]report.Evidence{
				{Pos: limit.Pos(), Label: "the query gets the condition here"},
				{Pos: or.Pos(), Label: "a row with only this alternative is also in the result", Kind: report.StepConflict},
			})
	})
}

// firstAlternative returns the call that gave the query db the first alternative as its last condition, or nil. other is the
// text of the second alternative. A loop can add the two alternatives in different runs:
//
//	if i == 0 { q = q.Where("name LIKE ?", word) } else { q = q.Or("name LIKE ?", word) }
func firstAlternative(db ssa.Value, other string, seen map[ssa.Value]bool) *ssa.Call {
	db = engine.Origin(db)
	if seen[db] {
		return nil
	}
	seen[db] = true
	switch x := db.(type) {
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if first := firstAlternative(edge, other, seen); first != nil {
				return first
			}
		}
	case *ssa.Call:
		if addsAnd.HasFunc(inspect.CalleeOf(&x.Call)) && areAlternatives(conditionText(x), other) {
			return x
		}
	}
	return nil
}

// conditionText returns the constant SQL text of the condition that call adds, or "".
func conditionText(call *ssa.Call) string {
	text, _ := inspect.StringConst(inspect.ArgsOf(&call.Call)[1])
	return strings.ToUpper(text)
}

// areAlternatives reports whether a and b, in capital letters, are two alternatives of one choice: two searches for a text,
// or two values of one column. A text with AND possibly repeats the other conditions.
func areAlternatives(a, b string) bool {
	if a == "" || b == "" || strings.Contains(a, " AND ") || strings.Contains(b, " AND ") {
		return false
	}
	return searchesText(a) && searchesText(b) || columnOf(a) != "" && columnOf(a) == columnOf(b)
}

// searchesText reports whether condition, in capital letters, uses LIKE or ILIKE.
func searchesText(condition string) bool { return strings.Contains(condition, "LIKE ") }

// columnOf returns the column that condition compares with one value, or "".
func columnOf(condition string) string {
	column, _, ok := strings.Cut(condition, "=")
	if !ok || strings.ContainsAny(column, "<>!") {
		return ""
	}
	return strings.TrimSpace(column)
}

// limitBefore returns the call that gave the query db a condition that is not a search for a text, or nil.
func limitBefore(db ssa.Value, seen map[ssa.Value]bool) *ssa.Call {
	db = engine.Origin(db)
	if seen[db] {
		return nil
	}
	seen[db] = true
	switch x := db.(type) {
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if limit := limitBefore(edge, seen); limit != nil {
				return limit
			}
		}
	case *ssa.Call:
		callee := inspect.CalleeOf(&x.Call)
		if !callsGorm.HasFunc(callee) || addsOr.HasFunc(callee) || callee.Name() == "Session" {
			return nil // Session can start a new query
		}
		if isLimit(x) {
			return x
		}
		return limitBefore(x.Call.Args[0], seen)
	}
	return nil
}

// limitAfter returns the call that gives the query db a condition later, or nil.
func limitAfter(db ssa.Value, seen map[ssa.Value]bool) *ssa.Call {
	if seen[db] {
		return nil
	}
	seen[db] = true
	for _, ref := range *db.Referrers() {
		var limit *ssa.Call
		switch x := ref.(type) {
		case *ssa.Phi:
			limit = limitAfter(x, seen)
		case *ssa.Call:
			callee := inspect.CalleeOf(&x.Call)
			if !callsGorm.HasFunc(callee) || callee.Name() == "Session" || x.Call.Args[0] != db {
				continue
			}
			if isLimit(x) {
				return x
			}
			limit = limitAfter(x, seen)
		}
		if limit != nil {
			return limit
		}
	}
	return nil
}

// isLimit reports whether call adds a condition with a known text that is not a search for a text. The conditions 1 = 1 and
// true permit each row.
func isLimit(call *ssa.Call) bool {
	if !addsAnd.HasFunc(inspect.CalleeOf(&call.Call)) {
		return false
	}
	text := conditionText(call)
	return strings.ContainsFunc(text, unicode.IsLetter) && text != "TRUE" && !searchesText(text)
}
