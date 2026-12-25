package resource

import (
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const bothGorm = "(*gorm.io/gorm.DB) (*github.com/jinzhu/gorm.DB)"

var (
	// runsQuery matches the methods of gorm that run a query and give its error in a new *gorm.DB.
	runsQuery = engine.NewFuncSet(map[string]string{
		bothGorm: "Create CreateInBatches Save First Take Last Find Scan Count Pluck Update Updates UpdateColumn UpdateColumns Delete Exec FirstOrCreate FirstOrInit",
	})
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
// Each query on a shared connection or on a new session returns a new *gorm.DB with the error. But a query on the result of
// a method such as Where changes that result.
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
			if query == nil || reported[query] {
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
		return ok && startsSession.HasFunc(inspect.CalleeOf(&call.Call))
	case *ssa.Call:
		return startsSession.HasFunc(inspect.CalleeOf(&x.Call))
	case *ssa.UnOp:
		return databaseAt(x.X).base != nil && !holdsQuery(c, x.X)
	}
	return false
}

// holdsQuery reports whether the package possibly stores a query, as in q.db = q.db.Where(...), in the package variable or
// the field at addr.
func holdsQuery(c *inspect.Checker, addr ssa.Value) bool {
	same := func(other ssa.Value) bool {
		if field, ok := addr.(*ssa.FieldAddr); ok {
			stored, ok := other.(*ssa.FieldAddr)
			if !ok {
				return false
			}
			a, okA := engine.FieldVar(field)
			b, okB := engine.FieldVar(stored)
			return okA && okB && a == b
		}
		return other == addr
	}
	return slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool {
		return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			if !ok || !same(store.Addr) {
				return false
			}
			call, ok := engine.Origin(store.Val).(*ssa.Call)
			return ok && !startsSession.HasFunc(inspect.CalleeOf(&call.Call)) && isGormMethod(call)
		})
	})
}
