package leaks

import (
	"fmt"
	"go/token"
	"regexp"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// givesRequestText matches the functions that give a text of a request, which the client selects.
	// The routes of gorilla/mux and chi can have a pattern for the text, such as {id:[0-9]+}, so the rule does not know
	// these packages.
	givesRequestText = regexp.MustCompile(`^(\(net/url\.Values\)\.Get|\(\*net/http\.Request\)\.(FormValue|PostFormValue|PathValue)` +
		`|\(\*github\.com/gin-gonic/gin\.Context\)\.(Param|Query|PostForm|DefaultQuery|DefaultPostForm)` +
		`|\(github\.com/labstack/echo(/v\d+)?\.Context\)\.(Param|QueryParam|FormValue)` +
		`|\(\*github\.com/gofiber/fiber(/v2)?\.Ctx\)\.(Params|Query|FormValue)|\(github\.com/gofiber/fiber/v3\.Ctx\)\.(Params|Query|FormValue)` +
		`|\(github\.com/julienschmidt/httprouter\.Params\)\.ByName)$`)
	// changesOnlySpaces matches the functions that do not remove SQL from a text.
	changesOnlySpaces = regexp.MustCompile(`^strings\.(TrimSpace|Trim|TrimLeft|TrimRight|TrimPrefix|TrimSuffix|ToLower|ToUpper)$`)
	// getsSQL matches the methods that have a parameter with an SQL statement.
	getsSQL = regexp.MustCompile(`^\(\*?(database/sql\.(DB|Tx|Conn)|github\.com/jmoiron/sqlx\.(DB|Tx|Conn)|github\.com/jackc/pgx/v\d(/pgxpool)?\.(Conn|Pool|Tx))\)\.`)
	// addsSQL matches the methods of gorm whose first argument is SQL.
	addsSQL = regexp.MustCompile(`^\(\*(gorm\.io|github\.com/jinzhu)/gorm\.DB\)\.(Where|Or|Not|Raw|Exec|Order|Having)$`)
	// addsCondition matches the methods of gorm whose second argument is SQL.
	addsCondition = regexp.MustCompile(`^\(\*(gorm\.io|github\.com/jinzhu)/gorm\.DB\)\.(First|Last|Take|Find|Delete)$`)
)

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
		source := requestText(statement, 0)
		if source == nil || examinesRequestText(source) {
			return
		}
		why := "the statement contains the text that " + calleeOf(&source.Call).Name() + " gives"
		whole, ok := engine.Origin(statement).(*ssa.Call)
		if ok && calleeOf(&whole.Call).FullName() != "fmt.Sprintf" && addsCondition.MatchString(name) {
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
	case addsSQL.MatchString(name) && len(args) > 1:
		return args[1]
	case addsCondition.MatchString(name) && len(args) > 2:
		return args[2]
	case getsSQL.MatchString(name):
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

// requestText returns the call that gives the text of a request, if v contains this text without a change that can
// remove SQL.
func requestText(v ssa.Value, depth int) *ssa.Call {
	if depth == maxTextSteps {
		return nil
	}
	v = engine.Origin(v)
	if !isString(v.Type()) {
		return nil
	}
	switch x := v.(type) {
	case *ssa.BinOp:
		if x.Op != token.ADD {
			return nil
		}
		if source := requestText(x.X, depth+1); source != nil {
			return source
		}
		return requestText(x.Y, depth+1)
	case *ssa.Call:
		callee := calleeOf(&x.Call)
		if callee == nil {
			return nil
		}
		switch name := callee.FullName(); {
		case givesRequestText.MatchString(name):
			return x
		case changesOnlySpaces.MatchString(name):
			return requestText(x.Call.Args[0], depth+1)
		case name == "fmt.Sprintf":
			for _, arg := range argsOf(&x.Call) {
				if source := requestText(arg, depth+1); source != nil {
					return source
				}
			}
		}
	}
	return nil
}

// examinesRequestText reports whether the code possibly examines the text of source, or of a different call that gives
// the same text, as in strconv.Atoi(c.Param("id")).
func examinesRequestText(source *ssa.Call) bool {
	name, key := calleeOf(&source.Call).FullName(), constantKey(source)
	return anyInstr(source.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && calleeOf(&call.Call) != nil && calleeOf(&call.Call).FullName() == name && constantKey(call) == key && examinesText(call, 0)
	})
}

// constantKey returns the first constant text in the arguments of call.
func constantKey(call *ssa.Call) string {
	for _, arg := range call.Call.Args {
		if text, ok := stringConst(arg); ok {
			return text
		}
	}
	return ""
}

// examinesText reports whether the code can refuse some texts: it compares the text with a different text that is not
// empty, or gives it to a function. A function that only formats or writes the text gets it as an interface.
func examinesText(text ssa.Value, depth int) bool {
	if depth == maxTextSteps {
		return true
	}
	for _, ref := range *text.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.MakeInterface:
		case *ssa.BinOp:
			if x.Op == token.ADD {
				continue
			}
			first, _ := stringConst(x.X)
			second, _ := stringConst(x.Y)
			if first != "" || second != "" || !isConst(x.X) && !isConst(x.Y) {
				return true
			}
		case *ssa.Call:
			if _, ok := x.Call.Value.(*ssa.Builtin); ok {
				continue // len
			}
			callee := calleeOf(&x.Call)
			if callee == nil {
				return true
			}
			switch name := callee.FullName(); {
			case changesOnlySpaces.MatchString(name):
				if examinesText(x, depth+1) {
					return true
				}
			case sqlOf(x, name) != nil:
			default:
				return true
			}
		default:
			return true
		}
	}
	return false
}
