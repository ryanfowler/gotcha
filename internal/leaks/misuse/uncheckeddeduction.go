package misuse

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// CheckUncheckedDeductions reports a deduction with a condition whose result the code ignores:
//
//	_, err = tx.Exec("UPDATE accounts SET balance = balance - $1 WHERE id = $2 AND balance >= $1", amount, from)
//	if err != nil { return err }
//	_, err = tx.Exec("UPDATE accounts SET balance = balance + $1 WHERE id = $2", amount, to)
//
// If the balance is not sufficient, the first statement changes no row and gives no error, so the second person gets the
// money and the first person does not pay.
func CheckUncheckedDeductions(c *inspect.Checker) {
	usesSQLite, _ := c.Pass.ResultOf[SQLiteAnalyzer].(bool)
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		var column string
		if statement, ok := statementOf(call, name); ok {
			column = deductedIn(statement)
			table, _, _ := statement.Assignments()
			if column == "" || !ignoresResult(call) || examinedBefore(c, fn, call, statement, column, usesSQLite) || locksTable(c, table) {
				return
			}
			column = strings.ToLower(column)
		} else if savesText.Has(name) {
			if column = deductedByGorm(c, call); column == "" || !readsOnlyError(call) {
				return
			}
		}
		if column == "" || protectsRow(c, fn) {
			return
		}
		c.Emit(fn, report.RuleUncheckedDeduction, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a deduction that did not occur looks like a success",
			"if "+column+" is too small, the condition finds no row, and this call changes nothing but gives no error; the code ignores the number of changed rows and continues; stop if RowsAffected is 0",
			[]report.Evidence{{Pos: call.Pos(), Label: "the error is nil, also if no row has a sufficient amount", Kind: report.StepConflict}})
	})
}

// deductedIn returns the column that the statement makes smaller only if its value is sufficient, or "".
func deductedIn(statement inspect.SQLStatement) string {
	table, values, condition := statement.Assignments()
	for _, set := range values {
		if isAmount(set.Column) && !namesCart.Matches(table) && slices.Contains(set.Value, set.Column) && slices.Contains(set.Value, "-") &&
			!slices.Contains(statement, "RETURNING") && comparesAmount(condition, set.Column) {
			return set.Column
		}
	}
	return ""
}

// comparesAmount reports whether the condition has a limit for the column, as in balance >= $1 or balance - $1 >= 0.
func comparesAmount(condition inspect.SQLStatement, column string) bool {
	for at, word := range condition {
		if word != column {
			continue
		}
		end := at + 1
		if end < len(condition) && condition[end] == "-" {
			end += 2
		}
		if end < len(condition) && condition[end] == ">" || at >= 2 && (condition[at-1] == "<" || condition[at-2] == "<") {
			return true
		}
	}
	return false
}

// ignoresResult reports whether the code does not use the first result of a call that gives a result and an error.
func ignoresResult(call *ssa.Call) bool {
	return !slices.ContainsFunc(*call.Referrers(), func(use ssa.Instruction) bool {
		result, ok := use.(*ssa.Extract)
		return !ok || result.Index == 0 && len(*result.Referrers()) > 0
	})
}

// examinedBefore reports whether the function reads the amount in a transaction of a database that is possibly SQLite, where
// no other request can change the amount before the deduction.
func examinedBefore(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, statement inspect.SQLStatement, column string, usesSQLite bool) bool {
	if !usesSQLite && !slices.Contains(statement, "?") {
		return false
	}
	table, _, _ := statement.Assignments()
	return slices.ContainsFunc(scansOf(c, fn, table, column), func(read *amountRead) bool {
		return inSQLTransaction(read.query) && inspect.CanFollow(read.scan, call)
	})
}

// deductedByGorm returns the column that a call such as this one makes smaller, or "":
//
//	db.Model(&Product{}).Where("id = ? AND stock >= ?", id, n).Update("stock", gorm.Expr("stock - ?", n))
func deductedByGorm(c *inspect.Checker, call *ssa.Call) string {
	args := inspect.ArgsOf(&call.Call)
	if len(args) != 3 {
		return ""
	}
	column, _ := inspect.StringConst(args[1])
	expr, ok := inspect.MadeFrom(args[2]).(*ssa.Call)
	if !ok || !isAmount(column) || !makesExpr.HasFunc(engine.CalleeOf(&expr.Call)) {
		return ""
	}
	text, _ := inspect.StringConst(inspect.ArgsOf(&expr.Call)[0])
	if words := strings.Fields(text); len(words) < 3 || !strings.EqualFold(words[0], column) || words[1] != "-" {
		return ""
	}
	for part := range queryCalls(args[0]) {
		if !hasConditions.HasFunc(engine.CalleeOf(&part.Call)) {
			continue
		}
		condition, _ := inspect.StringConst(inspect.MadeFrom(inspect.ArgsOf(&part.Call)[1]))
		if comparesAmount(strings.Fields(strings.ToUpper(strings.NewReplacer(">", " > ", "<", " < ", "=", " = ").Replace(condition))), strings.ToUpper(column)) {
			return column
		}
	}
	return ""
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
