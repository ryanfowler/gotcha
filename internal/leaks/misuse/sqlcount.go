package misuse

import (
	"fmt"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// runsSQL matches the functions that get a statement, and then one argument for each placeholder of the statement.
	runsSQL = inspect.NewFuncSet(map[string]string{
		"(*database/sql.DB) (*database/sql.Tx) (*database/sql.Conn) (*github.com/jmoiron/sqlx.DB) " +
			"(*github.com/jmoiron/sqlx.Tx) (*github.com/jmoiron/sqlx.Conn) (*github.com/jackc/pgx/v4.Conn) " +
			"(github.com/jackc/pgx/v4.Tx) (*github.com/jackc/pgx/v4/pgxpool.Pool) " +
			"(*github.com/jackc/pgx/v4/pgxpool.Conn) (*github.com/jackc/pgx/v4/pgxpool.Tx) " +
			"(*github.com/jackc/pgx/v5.Conn) (github.com/jackc/pgx/v5.Tx) (*github.com/jackc/pgx/v5/pgxpool.Pool) " +
			"(*github.com/jackc/pgx/v5/pgxpool.Conn) (*github.com/jackc/pgx/v5/pgxpool.Tx)": "Exec ExecContext Query QueryContext QueryRow QueryRowContext Queryx QueryxContext QueryRowx " +
			"QueryRowxContext",
	})
	// scansColumns matches the methods that get one argument for each column of the result.
	scansColumns = inspect.NewFuncSet(map[string]string{
		"(*database/sql.Row) (*database/sql.Rows) (github.com/jackc/pgx/v4.Row) (github.com/jackc/pgx/v4.Rows) " +
			"(github.com/jackc/pgx/v5.Row) (github.com/jackc/pgx/v5.Rows)": "Scan",
	})
)

// CheckSQLCounts reports the SQL statements for which a number of values is wrong, so that the call always fails:
//
//	db.Exec("INSERT INTO users (name, age) VALUES (?, ?)", name) // no value for the second placeholder
//	db.QueryRow("SELECT name, age FROM users").Scan(&name)       // no variable for the second column
func CheckSQLCounts(c *inspect.Checker) {
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if statement, ok := statementOf(call, name); ok {
			checkStatementCounts(c, fn, call, statement)
		} else if scansColumns.Has(name) {
			checkColumnCount(c, fn, call)
		}
	})
}

// statementOf returns the constant statement that call runs. name is the full name of its callee.
func statementOf(call *ssa.Call, name string) (inspect.SQLStatement, bool) {
	if !runsSQL.Has(name) {
		return nil, false
	}
	text, ok := inspect.StringConst(call.Call.Args[len(call.Call.Args)-2])
	if !ok {
		return nil, false
	}
	return inspect.ParseStatement(text)
}

func checkStatementCounts(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, statement inspect.SQLStatement) {
	if columns, values, ok := statement.InsertCounts(); ok && columns != values {
		reportSQLCount(c, fn, call, "an INSERT statement has a wrong number of values",
			fmt.Sprintf("the statement names %s, but it gives %s, so the database always refuses it", counted(columns, "column"), counted(values, "value")))
		return
	}
	want, ok := statement.Placeholders()
	if !ok {
		return
	}
	args, ok := inspect.VariadicArgs(&call.Call)
	if !ok || len(args) == want || hasNamedValue(args) {
		return
	}
	effect := "it always fails"
	if len(args) > want {
		effect = "it fails, or ignores a value; a placeholder between quotes is only text"
	}
	reportSQLCount(c, fn, call, "an SQL statement gets a wrong number of arguments",
		fmt.Sprintf("the statement needs %s, but the call gives %s, so %s", counted(want, "argument"), counted(len(args), "argument"), effect))
}

func checkColumnCount(c *inspect.Checker, fn *ssa.Function, scan *ssa.Call) {
	args, ok := inspect.VariadicArgs(&scan.Call)
	if !ok {
		return
	}
	_, on := inspect.MethodCall(&scan.Call)
	result := engine.Origin(on)
	if x, ok := result.(*ssa.Extract); ok {
		result = x.Tuple
	}
	query, ok := result.(*ssa.Call)
	if !ok || inspect.CalleeOf(&query.Call) == nil {
		return
	}
	statement, ok := statementOf(query, c.FullName(inspect.CalleeOf(&query.Call)))
	if !ok {
		return
	}
	if columns, ok := statement.Columns(); ok && columns != len(args) && !scansRow(args) {
		reportSQLCount(c, fn, scan, "a Scan gets a wrong number of variables",
			fmt.Sprintf("the statement at %s gives %s, but Scan gets %s, so it always fails", c.At(query.Pos()), counted(columns, "column"), counted(len(args), "variable")))
	}
}

func reportSQLCount(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, title, why string) {
	c.Emit(fn, report.RuleSQLCount, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg), title, why,
		[]report.Evidence{{Pos: call.Pos(), Label: "the numbers are different in this call", Kind: report.StepConflict}})
}

func counted(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// hasNamedValue reports whether an argument is not the value of one placeholder, such as sql.Named or an option of pgx.
func hasNamedValue(args []ssa.Value) bool {
	for _, arg := range args {
		if name := inspect.TypeName(inspect.MadeFrom(arg).Type()); name == "database/sql.NamedArg" || strings.HasPrefix(name, "github.com/jackc/pgx/") {
			return true
		}
	}
	return false
}

// scansRow reports whether the only argument can take all the columns, as pgx.RowScanner does.
func scansRow(args []ssa.Value) bool {
	return len(args) == 1 && types.NewMethodSet(inspect.MadeFrom(args[0]).Type()).Lookup(nil, "ScanRow") != nil
}
