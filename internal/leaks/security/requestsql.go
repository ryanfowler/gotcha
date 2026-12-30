package security

import (
	"fmt"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/leaks/textflow"
	"github.com/ryanfowler/gotcha/internal/report"
)

// sqlRunners has the types that run an SQL statement, as in engine.NewFuncSet.
const sqlRunners = "(*database/sql.DB) (*database/sql.Tx) (*database/sql.Conn) (*github.com/jmoiron/sqlx.DB) " +
	"(*github.com/jmoiron/sqlx.Tx) (*github.com/jmoiron/sqlx.Conn) (*github.com/jackc/pgx/v4.Conn) " +
	"(github.com/jackc/pgx/v4.Tx) (*github.com/jackc/pgx/v4/pgxpool.Pool) " +
	"(*github.com/jackc/pgx/v4/pgxpool.Conn) (*github.com/jackc/pgx/v4/pgxpool.Tx) " +
	"(*github.com/jackc/pgx/v5.Conn) (github.com/jackc/pgx/v5.Tx) (*github.com/jackc/pgx/v5/pgxpool.Pool) " +
	"(*github.com/jackc/pgx/v5/pgxpool.Conn) (*github.com/jackc/pgx/v5/pgxpool.Tx)"

var (
	// getsSQL matches the methods that have a parameter with an SQL statement.
	getsSQL = engine.NewFuncSet(map[string]string{sqlRunners: "*"})
	// addsSQL matches the methods of gorm whose first argument is a part of a statement, and runsSQL those for a full statement.
	addsSQL = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Where Or Not Order Having Joins Select Group"})
	runsSQL = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Raw Exec"})
	// addsCondition matches the methods of gorm whose second argument is SQL.
	addsCondition = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "First Last Take Find Delete"})
	// sqlBuilds matches the functions that build an SQL fragment from string arguments.
	sqlBuilds = engine.NewFuncSet(map[string]string{
		"strings": "TrimSpace TrimPrefix TrimSuffix ToLower ToUpper",
		"fmt":     "Sprintf",
	})
)

// sqlFlow knows the texts of a request that the rules about passwords and commands need.
var sqlFlow = requestFlow{gives: givesRequestText, builds: sqlBuilds}

// sqlSink is the place in an SQL statement.
var sqlSink = flowSink{place: facts.InSQL, origins: (*textflow.Flow).OriginsOf, textOf: func(call *ssa.Call) (ssa.Value, bool) {
	name := engine.CalleeOf(&call.Call).FullName()
	return sqlOf(call, name), !addsSQL.Has(name) && !addsCondition.Has(name)
}}

// CheckRequestSQL reports the SQL statements that contain a text of a request:
//
//	db.First(&user, c.Param("id"))                                    // gorm uses a text as SQL
//	db.Query("SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'")
//	store.Find(r.FormValue("name"))                                   // if Find puts its parameter into a statement
//
// The rule is silent if a condition on the way to the statement possibly examines the text. It is also silent if the text of the
// client is the full statement, because an SQL console does this on purpose.
func CheckRequestSQL(c *inspect.Checker) {
	t := c.Pass.ResultOf[TextAnalyzer].(*textUses)
	flow := t.flow.Fork()
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
		t.eachOrigin(&sqlSink, flow, call, func(origin textflow.Origin, place placedText) bool {
			if origin.Parameter() != textflow.NoParameter || place.whole || isForTests(c, fn, call.Pos()) {
				return true
			}
			reportRequestSQL(c, fn, call, origin, place)
			return false
		})
	})
}

func reportRequestSQL(c *inspect.Checker, fn *ssa.Function, call *ssa.Call, origin textflow.Origin, place placedText) {
	callee, text := engine.CalleeOf(&call.Call), origin.String()
	label := "the text becomes a part of the statement here"
	why := "the statement contains " + text
	if place.inside {
		why = fmt.Sprintf("%s puts %s into the statement at %s", callee.Name(), text, place.at)
		label = callee.Name() + " puts the text into a statement"
	} else if addsCondition.HasFunc(callee) && !joinsText(engine.Origin(sqlOf(call, callee.FullName()))) {
		why = fmt.Sprintf("%s uses %s as SQL if it is not a number", callee.Name(), text)
	}
	c.Emit(fn, report.RuleRequestInSQL, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"a client can change this SQL statement", why+", so a client can change the statement; give the text as a parameter, as in \"id = ?\", id",
		[]report.Evidence{
			{Pos: origin.Pos(), Label: "the text of the request comes from here"},
			{Pos: call.Pos(), Label: label, Kind: report.StepConflict},
		})
}

// joinsText reports whether v is a text that the code makes from more than one part.
func joinsText(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	_, sum := v.(*ssa.BinOp)
	return sum || ok && inspect.CalleeName(call) == "fmt.Sprintf"
}

// sqlOf returns the argument of call that contains SQL, or nil if there is none.
func sqlOf(call *ssa.Call, name string) ssa.Value {
	args := inspect.ArgsOf(&call.Call)
	switch {
	case (addsSQL.Has(name) || runsSQL.Has(name)) && len(args) > 1:
		return args[1]
	case addsCondition.Has(name) && len(args) > 2:
		return args[2]
	case getsSQL.Has(name):
		return textNamed(call, "query", "sql")
	}
	return nil
}

// textNamed returns the text argument of call for the first parameter with one of names, or nil.
func textNamed(call *ssa.Call, names ...string) ssa.Value {
	params := engine.CalleeOf(&call.Call).Signature().Params()
	first := len(call.Call.Args) - params.Len() // 1 if the receiver is an argument
	for i := range params.Len() {
		if slices.Contains(names, params.At(i).Name()) && inspect.IsString(params.At(i).Type()) {
			return call.Call.Args[first+i]
		}
	}
	return nil
}
