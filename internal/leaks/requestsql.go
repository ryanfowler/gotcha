package leaks

import (
	"fmt"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// getsSQL matches the methods that have a parameter with an SQL statement.
	getsSQL = newFuncSet(map[string]string{
		"(*database/sql.DB) (*database/sql.Tx) (*database/sql.Conn) (*github.com/jmoiron/sqlx.DB) " +
			"(*github.com/jmoiron/sqlx.Tx) (*github.com/jmoiron/sqlx.Conn) (*github.com/jackc/pgx/v4.Conn) " +
			"(github.com/jackc/pgx/v4.Tx) (*github.com/jackc/pgx/v4/pgxpool.Pool) " +
			"(*github.com/jackc/pgx/v4/pgxpool.Conn) (*github.com/jackc/pgx/v4/pgxpool.Tx) " +
			"(*github.com/jackc/pgx/v5.Conn) (github.com/jackc/pgx/v5.Tx) (*github.com/jackc/pgx/v5/pgxpool.Pool) " +
			"(*github.com/jackc/pgx/v5/pgxpool.Conn) (*github.com/jackc/pgx/v5/pgxpool.Tx)": "*",
	})
	// addsSQL matches the methods of gorm whose first argument is SQL.
	addsSQL = newFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Where Or Not Raw Exec Order Having Joins"})
	// addsCondition matches the methods of gorm whose second argument is SQL.
	addsCondition = newFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "First Last Take Find Delete"})
)

// sqlFlow follows a text of a request into an SQL statement.
var sqlFlow = requestFlow{
	gives: givesRequestText,
	builds: newFuncSet(map[string]string{
		"strings": "TrimSpace TrimPrefix TrimSuffix ToLower ToUpper",
		"fmt":     "Sprintf",
	}),
	uses: func(call *ssa.Call, name string) bool { return sqlOf(call, name) != nil },
}

// checkRequestSQL reports the SQL statements that contain a text of a request:
//
//	db.First(&user, c.Param("id"))                                    // gorm uses a text as SQL
//	db.Query("SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'")
//
// The rule is silent if the code possibly examines the text.
func (c *checker) checkRequestSQL() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		statement := sqlOf(call, name)
		if statement == nil {
			return
		}
		source := sqlFlow.source(statement, 0)
		if source == nil || sqlFlow.examines(source) {
			return
		}
		why := "the statement contains the text that " + calleeOf(&source.Call).Name() + " gives"
		whole, ok := engine.Origin(statement).(*ssa.Call)
		if ok && calleeOf(&whole.Call).FullName() != "fmt.Sprintf" && addsCondition.has(name) {
			why = fmt.Sprintf("%s uses a text that is not a number as SQL, and the text comes from %s", calleeOf(&call.Call).Name(), calleeOf(&source.Call).Name())
		}
		c.emit(fn, report.RuleRequestInSQL, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
			"a client can change this SQL statement", why+", so a client can change the statement; give the text as a parameter, as in \"id = ?\", id",
			[]report.Evidence{
				{Pos: source.Pos(), Label: "the text of the request comes from here"},
				{Pos: call.Pos(), Label: "the text becomes a part of the statement here", Kind: report.StepConflict},
			})
	})
}

// sqlOf returns the argument of call that contains SQL, or nil if there is none.
func sqlOf(call *ssa.Call, name string) ssa.Value {
	args := argsOf(&call.Call)
	switch {
	case addsSQL.has(name) && len(args) > 1:
		return args[1]
	case addsCondition.has(name) && len(args) > 2:
		return args[2]
	case getsSQL.has(name):
		params := call.Call.Signature().Params()
		first := len(call.Call.Args) - params.Len() // 1 if the receiver is an argument
		for i := range params.Len() {
			if name := params.At(i).Name(); (name == "query" || name == "sql") && isString(params.At(i).Type()) {
				return call.Call.Args[first+i]
			}
		}
	}
	return nil
}
