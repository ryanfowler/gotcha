package errcheck

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// changesEntry matches the calls that change or remove one entry, and that give no error if the entry is missing.
	changesEntry = engine.NewFuncSet(map[string]string{
		"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)":    "Delete Update Updates UpdateColumn UpdateColumns",
		"(*go.mongodb.org/mongo-driver/v*/mongo.Collection)": "UpdateOne UpdateByID DeleteOne ReplaceOne",
	})
	// findsEntry matches the method of gorm that gives no error for a missing entry. With a list, an empty result is correct.
	// The same method of the first version of gorm gives an error.
	findsEntry = engine.NewFuncSet(map[string]string{"(*gorm.io/gorm.DB)": "Find"})
	// runsChange matches the calls that run an SQL statement without a result.
	runsChange = engine.NewFuncSet(map[string]string{
		"(*database/sql.DB) (*database/sql.Tx) (*database/sql.Conn) (*github.com/jmoiron/sqlx.DB) (*github.com/jmoiron/sqlx.Tx)":                       "Exec ExecContext",
		"(*github.com/jackc/pgx/v*.Conn) (*github.com/jackc/pgx/v*/pgxpool.Pool) (github.com/jackc/pgx/v*.Tx) (*github.com/jackc/pgx/v*/pgxpool.Conn)": "Exec",
	})
	// readsEntry matches the calls that read an entry from a database.
	readsEntry = engine.NewFuncSet(map[string]string{
		"(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)": "First Take Last Find Count Scan Pluck",
		"(*database/sql.DB) (*database/sql.Tx) (*database/sql.Conn) (*database/sql.Stmt) (*github.com/jmoiron/sqlx.DB) (*github.com/jmoiron/sqlx.Tx) github.com/jmoiron/sqlx": "Query* Get* Select*",
		"(*github.com/jackc/pgx/v*.Conn) (*github.com/jackc/pgx/v*/pgxpool.Pool) (github.com/jackc/pgx/v*.Tx) (*github.com/jackc/pgx/v*/pgxpool.Conn)":                        "Query*",
		"(*go.mongodb.org/mongo-driver/v*/mongo.Collection)": "Find* Count* Aggregate",
	})
	// namesLookup matches the names of functions of the program that can find out that an entry is missing.
	namesLookup = inspect.NameWords{
		Contains: inspect.Words("get find fetch exist query select lookup permi owne belong"),
		Starts:   inspect.Words("load read check count valid is has auth verify ensure require"),
	}
	// namesNoLookup matches the names that namesLookup also matches, but that read the ID of the user from the request.
	namesNoLookup = inspect.NameWords{Contains: inspect.Words("getuserid getcurrentuser fromcontext fromtoken getenv")}
	// namesMeasure matches the names of functions that count the replies with a status, but do not send them.
	namesMeasure = inspect.NameWords{Contains: inspect.Words("metric record observe counter track audit")}
	// namesAmount matches the names of the number of entries that a call changed.
	namesAmount = inspect.NameWords{Is: inspect.Words("RowsAffected DeletedCount MatchedCount ModifiedCount RowCount")}
)

// checkMissingStatus reports the comparison of an error with nil if the program then sends the status 404, but the call gives
// no error for a missing entry:
//
//	if err := db.Delete(&Book{}, id).Error; err != nil {
//		c.JSON(404, "no such book") // never for a missing book
//		return
//	}
//	c.JSON(200, "deleted")
//
// It is silent if the function looks for the entry in a different way.
func checkMissingStatus(c *inspect.Checker, fn *ssa.Function, x *ssa.BinOp) {
	if x.Op != token.NEQ && x.Op != token.EQL {
		return
	}
	err := x.X
	if engine.IsNilConst(err) {
		err = x.Y
	} else if !engine.IsNilConst(x.Y) {
		return
	}
	if !inspect.IsError(err.Type()) {
		return
	}
	made := errorMaker(err)
	if made == nil || !ignoresMissing(made) || continuesLookup(made) {
		return
	}
	reply := missingReply(x, x.Op == token.NEQ)
	if reply == nil || looksForEntry(c, engine.Frame(fn), made) {
		return
	}
	name := inspect.CalleeOf(&made.Call).Name()
	c.Emit(fn, report.RuleImpossibleNotFound, x.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		name+" gives no error for a missing entry",
		"the program sends the status 404 if "+name+" at "+c.At(made.Pos())+" fails, but "+name+" gives no error if there is no entry, so a client with a wrong ID does not get this status; examine the number of entries in RowsAffected or in the result of "+name,
		[]report.Evidence{
			{Pos: made.Pos(), Label: "a missing entry is not an error for this call"},
			{Pos: x.Pos(), Label: "this error is nil for a missing entry", Kind: report.StepConflict},
			{Pos: reply.Pos(), Label: "the status 404 is only for a failure of the database"},
		})
}

// ignoresMissing reports whether call finds, changes, or removes one entry, and gives no error if the entry is missing.
func ignoresMissing(call *ssa.Call) bool {
	callee, args := inspect.CalleeOf(&call.Call), inspect.ArgsOf(&call.Call)
	switch {
	case changesEntry.HasFunc(callee):
		return true
	case findsEntry.HasFunc(callee):
		return len(args) > 1 && isOneEntry(inspect.MadeFrom(args[1]).Type())
	case runsChange.HasFunc(callee):
		for _, arg := range args {
			if inspect.IsString(arg.Type()) { // the statement is the first text
				text, _ := inspect.StringConst(arg)
				word := strings.ToUpper(inspect.FirstWord(strings.TrimSpace(text)))
				return word == "UPDATE" || word == "DELETE"
			}
		}
	}
	return false
}

// isOneEntry reports whether t is a pointer to a struct, or a pointer to such a pointer.
func isOneEntry(t types.Type) bool {
	for range 2 {
		pointer, ok := t.Underlying().(*types.Pointer)
		if !ok {
			return false
		}
		t = pointer.Elem()
		if _, ok := t.Underlying().(*types.Struct); ok {
			return true
		}
	}
	return false
}

// missingReply returns the call that gets the status 404 if condition is equal to holds, without a different condition.
func missingReply(condition ssa.Value, holds bool) (reply *ssa.Call) {
	for _, ref := range *condition.Referrers() {
		branch, ok := ref.(*ssa.If)
		if !ok {
			continue
		}
		inspect.AnyInstr(branch.Parent(), func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok || !slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
				status, ok := inspect.IntConst(arg)
				return ok && status == 404
			}) {
				return false
			}
			if callee := inspect.CalleeOf(&call.Call); callee != nil && (namesMeasure.Matches(callee.Name()) || inspect.WritesLog(callee.Name()) && isLogger(callee.FullName())) {
				return false
			}
			engine.VisitConditions(call, func(nearest *ssa.If, then bool) bool {
				if nearest == branch && then == holds {
					reply = call
				}
				return false
			})
			return reply != nil
		})
	}
	return reply
}

// looksForEntry reports whether fn, or a function literal in it, can find out that the entry of the call made is missing. It
// reads the entry before, or it examines the result of made.
func looksForEntry(c *inspect.Checker, fn *ssa.Function, made *ssa.Call) bool {
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return ok && namesAmount.Matches(field.Name())
		case *ssa.BinOp:
			return examinesEntry(x, made)
		case *ssa.Call:
			callee := inspect.CalleeOf(&x.Call)
			if callee == nil || x == made {
				return false
			}
			if namesAmount.Matches(callee.Name()) || readsEntry.HasFunc(callee) {
				return true
			}
			return namesLookup.Matches(callee.Name()) && !namesNoLookup.Matches(callee.Name()) && callee.Pkg() != nil && inspect.InModule(c.Pass, callee.Pkg())
		}
		return false
	}) || slices.ContainsFunc(fn.AnonFuncs, func(inner *ssa.Function) bool { return looksForEntry(c, inner, made) })
}

// examinesEntry reports whether x compares a field of the struct that made fills, or its length, as in user.ID == 0.
func examinesEntry(x *ssa.BinOp, made *ssa.Call) bool {
	args := inspect.ArgsOf(&made.Call)
	return slices.ContainsFunc([]ssa.Value{x.X, x.Y}, func(v ssa.Value) bool {
		if call, ok := v.(*ssa.Call); ok && inspect.IsBuiltin(&call.Call, "len") {
			v = call.Call.Args[0]
		}
		load, ok := engine.Origin(v).(*ssa.UnOp)
		if !ok {
			return false
		}
		addr := load.X
		for range engine.MaxSteps {
			field, ok := addr.(*ssa.FieldAddr)
			if !ok {
				break
			}
			addr = engine.Origin(field.X)
		}
		return slices.ContainsFunc(args, func(arg ssa.Value) bool { return inspect.MadeFrom(arg) == addr })
	})
}
