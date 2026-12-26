package misuse

import (
	"iter"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// makesExpr matches the functions that make a part of a statement, as in gorm.Expr("stock - ?", n).
var makesExpr = engine.NewFuncSet(map[string]string{"gorm.io/gorm github.com/jinzhu/gorm": "Expr"})

// CheckUncheckedUpdates reports an UPDATE that takes an amount only if the row has it, and whose number of rows the code ignores:
//
//	_, err = tx.Exec("UPDATE items SET free = free - $1 WHERE id = $2 AND free >= $1", n, id)
//	if err != nil { return err }
//
// If the row has less than the amount, the statement changes no row and gives no error, so the code continues as if it had
// the amount. The rule compares the arguments, so it is silent for a limit that only keeps a counter above 0, as in
// SET unread = unread - 1 WHERE unread > 0.
func CheckUncheckedUpdates(c *inspect.Checker) {
	usesSQLite, _ := c.Pass.ResultOf[SQLiteAnalyzer].(bool)
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		var update limitedUpdate
		if statement, ok := statementOf(call, name); ok {
			args, _ := inspect.VariadicArgs(&call.Call)
			update = limitedUpdate{statement, args}
			if !ignoresResult(call) {
				return
			}
		} else if savesText.Has(name) && readsOnlyError(call) {
			update = updateOfGorm(call)
		}
		column := update.limitedColumn()
		if column == "" || examinedBefore(c, fn, call, update, column, usesSQLite) || protectsRow(c, fn) || locksTable(c, update.table()) {
			return
		}
		c.Emit(fn, report.RuleUncheckedUpdate, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"an update that changed no row looks like a success",
			"if "+strings.ToLower(column)+" does not agree with the condition, this call changes no row and gives no error; the code ignores the number of changed rows and continues; stop if RowsAffected is 0",
			[]report.Evidence{{Pos: call.Pos(), Label: "the error is nil, also if the condition finds no row", Kind: report.StepConflict}})
	})
}

// A limitedUpdate is an UPDATE and its arguments.
type limitedUpdate struct {
	statement inspect.SQLStatement
	args      []ssa.Value
}

func (u limitedUpdate) table() string {
	table, _, _ := u.statement.Assignments()
	return table
}

// limitedColumn returns the column that the statement changes by an amount only if the condition permits the same amount, as in
// SET free = free - $1 WHERE free >= $1 or SET used = used + $1 WHERE used + $1 <= size. It returns "" for other statements.
func (u limitedUpdate) limitedColumn() string {
	_, values, condition := u.statement.Assignments()
	if slices.Contains(u.statement, "RETURNING") {
		return ""
	}
	for _, set := range values {
		value := set.Value
		if len(value) > 2 && value[1] == "." {
			value = value[2:]
		}
		if len(value) < 3 || value[0] != set.Column || value[1] != "-" && value[1] != "+" {
			continue
		}
		if amount := u.argument(value[2:]); amount != nil && u.limits(condition, set.Column, value[1], amount) {
			return set.Column
		}
	}
	return ""
}

// limits reports whether the condition compares the column with the amount, or the result of the change with a limit.
func (u limitedUpdate) limits(condition inspect.SQLStatement, column, operator string, amount ssa.Value) bool {
	isAmount := func(at int) bool {
		return at >= 0 && at < len(condition) && sameValue(u.argument(condition[at:at+1]), amount)
	}
	is := func(at int, tokens string) bool {
		return at >= 0 && at < len(condition) && strings.Contains(tokens, condition[at])
	}
	for at, word := range condition {
		if word != column {
			continue
		}
		if is(at+1, operator) && isAmount(at+2) && is(at+3, "<>") { // free - $1 >= 0
			return true
		}
		if operator == "+" {
			continue
		}
		if is(at+1, ">") && (isAmount(at+2) || is(at+2, "=") && isAmount(at+3)) { // free >= $1
			return true
		}
		if at >= 2 && condition[at-1] == "." {
			at -= 2
		}
		if is(at-1, "<") && isAmount(at-2) || is(at-1, "=") && is(at-2, "<") && isAmount(at-3) { // $1 <= free
			return true
		}
	}
	return false
}

// argument returns the value for the placeholder that part is, or nil.
func (u limitedUpdate) argument(part inspect.SQLStatement) ssa.Value {
	index := u.statement.ArgumentAt(part)
	if index < 0 || index >= len(u.args) {
		return nil
	}
	return engine.Origin(inspect.Unconverted(inspect.MadeFrom(u.args[index])))
}

// sameValue reports whether a and b are the same value, or are read from the same variable.
func sameValue(a, b ssa.Value) bool {
	if a == nil || b == nil {
		return false
	}
	x, isLoad := a.(*ssa.UnOp)
	y, alsoLoad := b.(*ssa.UnOp)
	return a == b || isLoad && alsoLoad && engine.SameAddress(x, y)
}

// ignoresResult reports whether the code does not use the first result of a call that gives a result and an error.
func ignoresResult(call *ssa.Call) bool {
	return !slices.ContainsFunc(*call.Referrers(), func(use ssa.Instruction) bool {
		result, ok := use.(*ssa.Extract)
		return !ok || result.Index == 0 && len(*result.Referrers()) > 0
	})
}

// examinedBefore reports whether the function reads the column in a transaction of a database that is possibly SQLite, where
// no other request can change the row before the update.
func examinedBefore(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, update limitedUpdate, column string, usesSQLite bool) bool {
	if !usesSQLite && !slices.Contains(update.statement, "?") {
		return false
	}
	return slices.ContainsFunc(scansOf(c, fn, update.table(), column), func(read *columnRead) bool {
		return inSQLTransaction(read.query) && inspect.CanFollow(read.scan, call)
	})
}

// updateOfGorm returns the statement that a call such as this one runs, with the name X for its table:
//
//	db.Model(&Product{}).Where("id = ? AND stock >= ?", id, n).Update("stock", gorm.Expr("stock - ?", n))
func updateOfGorm(call *ssa.Call) limitedUpdate {
	args := inspect.ArgsOf(&call.Call)
	if len(args) != 3 {
		return limitedUpdate{}
	}
	column, _ := inspect.StringConst(args[1])
	expr, ok := inspect.MadeFrom(args[2]).(*ssa.Call)
	if !ok || column == "" || !makesExpr.HasFunc(engine.CalleeOf(&expr.Call)) {
		return limitedUpdate{}
	}
	value, _ := inspect.StringConst(inspect.ArgsOf(&expr.Call)[0])
	values, ok := inspect.VariadicArgs(&expr.Call)
	if !ok {
		return limitedUpdate{}
	}
	var conditions []string
	for part := range queryCalls(args[0]) {
		if !hasConditions.HasFunc(engine.CalleeOf(&part.Call)) {
			continue
		}
		condition, isText := inspect.StringConst(inspect.MadeFrom(inspect.ArgsOf(&part.Call)[1]))
		if more, ok := inspect.VariadicArgs(&part.Call); ok && isText && strings.Count(condition, "?") == len(more) {
			conditions = append(conditions, "("+condition+")")
			values = append(values, more...)
		}
	}
	if len(conditions) == 0 {
		return limitedUpdate{}
	}
	statement, _ := inspect.ParseSQL("UPDATE x SET " + column + " = " + value + " WHERE " + strings.Join(conditions, " AND "))
	return limitedUpdate{statement, values}
}

// queryCalls gives the calls that make a query of gorm, the last one first.
func queryCalls(query ssa.Value) iter.Seq[*ssa.Call] {
	return func(yield func(*ssa.Call) bool) {
		for range engine.MaxSteps {
			call, ok := engine.Origin(query).(*ssa.Call)
			if !ok || engine.CalleeOf(&call.Call) == nil || !yield(call) {
				return
			}
			args := inspect.ArgsOf(&call.Call)
			if len(args) == 0 {
				return
			}
			query = args[0]
		}
	}
}

// readsOnlyError reports whether the code uses nothing but the field Error of the result of a call of gorm.
func readsOnlyError(call *ssa.Call) bool {
	return !slices.ContainsFunc(*call.Referrers(), func(use ssa.Instruction) bool {
		addr, ok := use.(*ssa.FieldAddr)
		if !ok {
			return true
		}
		field, ok := engine.FieldVar(addr)
		return !ok || field.Name() != "Error"
	})
}
