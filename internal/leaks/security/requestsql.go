package security

import (
	"fmt"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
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
	// addsSQL matches the methods of gorm whose first argument is SQL.
	addsSQL = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "Where Or Not Raw Exec Order Having Joins"})
	// addsCondition matches the methods of gorm whose second argument is SQL.
	addsCondition = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "First Last Take Find Delete"})
	// sqlBuilds matches the functions that build an SQL fragment from string arguments.
	sqlBuilds = engine.NewFuncSet(map[string]string{
		"strings": "TrimSpace TrimPrefix TrimSuffix ToLower ToUpper",
		"fmt":     "Sprintf",
	})
)

// sqlFlow follows a text of a request into an SQL statement.
var sqlFlow = requestFlow{
	gives:  givesRequestText,
	builds: sqlBuilds,
	uses: func(call *ssa.Call, name string, arg ssa.Value) bool {
		statement := sqlOf(call, name)
		return statement != nil && (arg == nil || statementContains(statement, engine.Origin(arg), 0))
	},
}

var sqlSink = textSink{
	place:    facts.InSQL,
	flow:     sqlFlow,
	packages: []string{"database/sql", "github.com/jmoiron/sqlx", "github.com/jackc/pgx", "gorm.io/gorm", "github.com/jinzhu/gorm"},
	inCall: func(_ *textUses, flow requestFlow, call *ssa.Call, name string) []ssa.Value {
		if statement := sqlOf(call, name); statement != nil {
			return sourcesOf(flow, statement)
		}
		return nil
	},
	inArgument: func(flow requestFlow, call *ssa.Call, param int) []ssa.Value {
		return sourcesOf(flow, argumentOf(call, param))
	},
}

// sourcesOf returns the text of a request in v, or nothing.
func sourcesOf(flow requestFlow, v ssa.Value) []ssa.Value {
	if source := flow.source(v, 0); source != nil {
		return []ssa.Value{source}
	}
	return nil
}

// CheckRequestSQL reports the SQL statements that contain a text of a request:
//
//	db.First(&user, c.Param("id"))                                    // gorm uses a text as SQL
//	db.Query("SELECT * FROM users WHERE name = '" + r.FormValue("name") + "'")
//	store.Find(r.FormValue("name"))                                   // if Find puts its parameter into a statement
//
// The rule is silent if the code possibly examines the text.
func CheckRequestSQL(c *inspect.Checker) {
	eachPlaced(c, &sqlSink, func(fn *ssa.Function, call *ssa.Call, text placedText) {
		callee, source := inspect.CalleeOf(&call.Call), text.source
		label := "the text becomes a part of the statement here"
		why := "the statement contains " + requestTextName(source)
		if text.inside {
			why = fmt.Sprintf("%s puts %s into the statement at %s", callee.Name(), requestTextName(source), text.at)
			label = callee.Name() + " puts the text into a statement"
		} else if addsCondition.HasFunc(callee) && !joinsText(engine.Origin(sqlOf(call, callee.FullName()))) {
			why = fmt.Sprintf("%s uses %s as SQL if it is not a number", callee.Name(), requestTextName(source))
		}
		c.Emit(fn, report.RuleRequestInSQL, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can change this SQL statement", why+", so a client can change the statement; give the text as a parameter, as in \"id = ?\", id",
			[]report.Evidence{
				{Pos: source.Pos(), Label: "the text of the request comes from here"},
				{Pos: call.Pos(), Label: label, Kind: report.StepConflict},
			})
	})
}

// joinsText reports whether v is a text that the code makes from more than one part.
func joinsText(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	_, sum := v.(*ssa.BinOp)
	return sum || ok && inspect.CalleeName(call) == "fmt.Sprintf"
}

// statementContains reports whether v is target or is built from target via string operations.
func statementContains(v, target ssa.Value, depth int) bool {
	if depth >= inspect.MaxTextSteps || v == nil {
		return false
	}
	v = engine.Origin(v)
	if inspect.SameOrigin(v, target) {
		return true
	}
	switch x := v.(type) {
	case *ssa.BinOp:
		return statementContains(x.X, target, depth+1) || statementContains(x.Y, target, depth+1)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if statementContains(edge, target, depth+1) {
				return true
			}
		}
	case *ssa.Convert:
		return statementContains(x.X, target, depth+1)
	case *ssa.ChangeType:
		return statementContains(x.X, target, depth+1)
	case *ssa.Call:
		if sqlBuilds.HasFunc(inspect.CalleeOf(&x.Call)) {
			for _, arg := range inspect.ArgsOf(&x.Call) {
				if statementContains(arg, target, depth+1) {
					return true
				}
			}
		}
	}
	return false
}

// sqlOf returns the argument of call that contains SQL, or nil if there is none.
func sqlOf(call *ssa.Call, name string) ssa.Value {
	args := inspect.ArgsOf(&call.Call)
	switch {
	case addsSQL.Has(name) && len(args) > 1:
		return args[1]
	case addsCondition.Has(name) && len(args) > 2:
		return args[2]
	case getsSQL.Has(name):
		params := inspect.CalleeOf(&call.Call).Signature().Params()
		first := len(call.Call.Args) - params.Len() // 1 if the receiver is an argument
		for i := range params.Len() {
			if name := params.At(i).Name(); (name == "query" || name == "sql") && inspect.IsString(params.At(i).Type()) {
				return call.Call.Args[first+i]
			}
		}
	}
	return nil
}
