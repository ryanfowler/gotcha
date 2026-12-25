package resource

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const bothGorm = "(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)"

var (
	// runsQuery matches the methods of gorm that run a query and give its error in a new *gorm.DB.
	runsQuery = engine.NewFuncSet(map[string]string{
		bothGorm: "Create CreateInBatches Save FindInBatches First Take Last Find Scan Count Pluck Update Updates UpdateColumn UpdateColumns Delete Exec FirstOrCreate FirstOrInit",
	})
	// changesError matches the methods of gorm that change the field Error of their receiver.
	changesError = engine.NewFuncSet(map[string]string{bothGorm: "Commit Rollback SavePoint RollbackTo AddError"})
	// namesQuery matches the names of types that normally hold a query, such as Paginator.
	namesQuery = inspect.NameWords{Contains: inspect.Words("paginat query builder scope filter")}
	// startsSession matches the functions that give a *gorm.DB that later queries do not change.
	startsSession = engine.NewFuncSet(map[string]string{
		bothGorm:                              "Session WithContext Debug Begin BeginTx New",
		"gorm.io/gorm github.com/jinzhu/gorm": "Open",
	})
)

// CheckLostQueryErrors reports the code that looks for the error of a query in the database, and not in the result of the
// query:
//
//	db.Create(&user)
//	if db.Error != nil { // always nil
//		return db.Error
//	}
//
// Each query on a shared connection or on a new session returns a new *gorm.DB with the error. But in the second version of
// gorm, a query on the result of a method such as Where changes that result.
func CheckLostQueryErrors(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		var queries []*ssa.Call // the queries whose result the code ignores
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if call, ok := instr.(*ssa.Call); ok && runsQuery.HasFunc(inspect.CalleeOf(&call.Call)) && isIgnored(call) {
				queries = append(queries, call)
			}
			return false
		})
		if len(queries) == 0 {
			continue
		}
		reported := make(map[*ssa.Call]bool)
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			read, ok := instr.(*ssa.FieldAddr)
			if !ok || !inspect.TypeIs(read.X.Type(), gormDB, "github.com/jinzhu/gorm.DB") {
				return false
			}
			field, ok := engine.FieldVar(read)
			if !ok || field.Name() != "Error" && field.Name() != "RowsAffected" || !isShared(c, read.X) {
				return false
			}
			db := databaseOf(read.X)
			var query *ssa.Call
			for _, q := range queries {
				if engine.Dominates(q, read) && databaseOf(startOfChain(q)) == db {
					query = q // the last one before the read
				}
			}
			if query == nil || reported[query] || changedBefore(read, db) {
				return false
			}
			reported[query] = true
			name := inspect.CalleeOf(&query.Call).Name()
			always := "nil"
			if field.Name() == "RowsAffected" {
				always = "0"
			}
			c.Emit(fn, report.RuleLostQueryError, read.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"the code does not examine the result of the query",
				name+" at "+c.At(query.Pos())+" returns its "+field.Name()+" in a new *gorm.DB, so the field "+field.Name()+" here is always "+always+"; examine the result of "+name,
				[]report.Evidence{
					{Pos: query.Pos(), Label: "the code ignores the result of this query"},
					{Pos: read.Pos(), Label: "the query does not change this field", Kind: report.StepConflict},
				})
			return false
		})
	}
}

// changedBefore reports whether a call such as db.Rollback() can change the field Error of db before read.
func changedBefore(read ssa.Instruction, db database) bool {
	return inspect.AnyInstr(read.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && changesError.HasFunc(inspect.CalleeOf(&call.Call)) && inspect.CanFollow(call, read) && databaseOf(call.Call.Args[0]) == db
	})
}

// isIgnored reports whether the code does not use the result of call.
func isIgnored(call *ssa.Call) bool {
	return !slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
		_, isDebug := ref.(*ssa.DebugRef)
		return !isDebug
	})
}

// startOfChain returns the database at the start of a chain of calls such as db.Set(...).Where(...).Save(&user).
func startOfChain(call *ssa.Call) ssa.Value {
	for range engine.MaxSteps {
		before, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		if !ok || !isGormMethod(before) || startsSession.HasFunc(inspect.CalleeOf(&before.Call)) {
			break
		}
		call = before
	}
	return call.Call.Args[0]
}

// isGormMethod reports whether call calls a method of *gorm.DB.
func isGormMethod(call *ssa.Call) bool {
	callee := call.Call.StaticCallee()
	return callee != nil && callee.Signature.Recv() != nil && inspect.TypeIs(callee.Signature.Recv().Type(), gormDB, "github.com/jinzhu/gorm.DB")
}

// isShared reports whether v is a connection or a session, which a query does not change. The value of a parameter is not
// known.
func isShared(c *inspect.Checker, v ssa.Value) bool {
	switch x := engine.Origin(v).(type) {
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && givesSession(call)
	case *ssa.Call:
		return givesSession(x)
	case *ssa.UnOp:
		if field, ok := x.X.(*ssa.FieldAddr); ok {
			owner := inspect.TypeName(field.X.Type())
			if namesQuery.Matches(owner[strings.LastIndex(owner, ".")+1:]) {
				return false
			}
		}
		return databaseAt(x.X).base != nil && !holdsQuery(c, x.X)
	}
	return false
}

// givesSession reports whether a query does not change the result of call. gorm changes a session with the option
// Initialized.
func givesSession(call *ssa.Call) bool {
	if !startsSession.HasFunc(inspect.CalleeOf(&call.Call)) {
		return false
	}
	return !slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
		options, ok := engine.Origin(arg).(*ssa.Alloc)
		return ok && slices.ContainsFunc(*options.Referrers(), func(ref ssa.Instruction) bool {
			addr, ok := ref.(*ssa.FieldAddr)
			if !ok {
				return false
			}
			field, ok := engine.FieldVar(addr)
			return ok && field.Name() == "Initialized"
		})
	})
}

// holdsQuery reports whether the package possibly stores a query, as in q.db = q.db.Where(...), in the package variable at
// addr, or in the field at addr of any value.
func holdsQuery(c *inspect.Checker, addr ssa.Value) bool {
	same := func(other ssa.Value) bool {
		field, ok := addr.(*ssa.FieldAddr)
		if !ok {
			return other == addr
		}
		stored, ok := other.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		a, okA := engine.FieldVar(field)
		b, okB := engine.FieldVar(stored)
		return okA && okB && a == b
	}
	return slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool {
		return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && same(store.Addr) && isQuery(c, store.Val, 0)
		})
	})
}

// isQuery reports whether v is possibly the result of a method such as Where. It follows the parameters and the results of
// the functions of the package. depth is the number of such functions.
func isQuery(c *inspect.Checker, v ssa.Value, depth int) bool {
	if depth == 3 {
		return true
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.Call:
		if isGormMethod(x) {
			return !givesSession(x)
		}
		callee := x.Call.StaticCallee()
		return callee != nil && callee.Pkg == x.Parent().Pkg && inspect.AnyInstr(callee, func(instr ssa.Instruction) bool {
			ret, ok := instr.(*ssa.Return)
			return ok && isQuery(c, engine.ReturnedValue(ret, 0), depth+1)
		})
	case *ssa.Parameter:
		index := slices.Index(x.Parent().Params, x)
		return slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool {
			return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
				call, ok := instr.(ssa.CallInstruction)
				return ok && call.Common().StaticCallee() == x.Parent() && index < len(call.Common().Args) && isQuery(c, call.Common().Args[index], depth+1)
			})
		})
	}
	return false
}
