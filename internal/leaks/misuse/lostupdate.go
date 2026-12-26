package misuse

import (
	"database/sql"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	readsRow          = engine.NewFuncSet(map[string]string{bothGorms: "First Take Last Find"})
	hasConditions     = engine.NewFuncSet(map[string]string{bothGorms: "Where"})
	savesRow          = engine.NewFuncSet(map[string]string{bothGorms: "Save Updates"})
	savesText         = engine.NewFuncSet(map[string]string{bothGorms: "Update UpdateColumn"})
	beginsTransaction = engine.NewFuncSet(map[string]string{bothGorms: "Begin BeginTx"})
	// namesLock matches the names of functions that keep other requests away, and noLock the names that only look so.
	namesLock = inspect.NameWords{Contains: inspect.Words("lock mutex"), Is: inspect.Words("version")}
	noLock    = inspect.NameWords{Contains: inspect.Words("block clock")}
	// locksInSQL has the parts of a statement or of an isolation level that keep other requests away.
	locksInSQL = []string{"FOR UPDATE", "FOR NO KEY UPDATE", "SERIALIZABLE", "REPEATABLE READ", "IMMEDIATE", "EXCLUSIVE", "LOCK TABLE", "LOCK(", "UPDLOCK"}
	// namesVersion matches the names of a field with which gorm finds that a different request changed the row.
	namesVersion = inspect.NameWords{Ends: inspect.Words("version")}
	// driversSQLite has the packages that are a driver for SQLite.
	driversSQLite = strings.Fields("gorm.io/driver/sqlite github.com/glebarez/sqlite github.com/glebarez/go-sqlite " +
		"github.com/jinzhu/gorm/dialects/sqlite github.com/mattn/go-sqlite3 modernc.org/sqlite github.com/ncruces/go-sqlite3/gormlite")
)

// CheckLostUpdates reports the changes of an amount in a database that a different request can overwrite:
//
//	db.First(&user, id)
//	user.Balance -= amount
//	db.Save(&user)
//
// Two requests at the same time read the same balance, and the second Save removes the change of the first one. A
// transaction does not prevent this without a lock of the row. The rule is silent if the function uses a lock, or if the
// row has a version. It is also silent for a transaction of SQLite, because there the second write fails.
func CheckLostUpdates(c *inspect.Checker) {
	usesSQLite, _ := c.Pass.ResultOf[SQLiteAnalyzer].(bool)
	checkSQLUpdates(c, usesSQLite)
	c.EachNamedCall(func(fn *ssa.Function, save *ssa.Call, name string) {
		change := changeWrittenBy(save, name)
		if change == nil || hasVersion(change.row) {
			return
		}
		read := readBefore(fn, change)
		if read == nil || usesLock(engine.Frame(fn)) || examinesOld(fn, change) || usesSQLite && inTransaction(read) {
			return
		}
		c.Emit(fn, report.RuleLostUpdate, save.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"two requests at the same time lose one change",
			"the function reads "+change.field.Name()+" at "+c.At(read.Pos())+" and writes the new amount later, so a request that changes the row between them loses its change; let the database calculate, as in Update(\"amount\", gorm.Expr(\"amount - ?\", n)), or lock the row with clause.Locking{Strength: \"UPDATE\"} in a transaction",
			[]report.Evidence{
				{Pos: read.Pos(), Label: "the function reads the row here"},
				{Pos: change.at.Pos(), Label: "the function calculates the new amount here"},
				{Pos: save.Pos(), Label: "the new amount replaces the amount in the database here", Kind: report.StepConflict},
			})
	})
}

// changeWrittenBy returns the change of an amount that a call of gorm writes to the database, or nil. name is the full name of
// its callee.
func changeWrittenBy(save *ssa.Call, name string) *amountChange {
	args := inspect.ArgsOf(&save.Call)
	switch {
	case savesRow.Has(name) && len(args) == 2:
		return changeBefore(engine.Origin(args[1]), nil, save)
	case savesText.Has(name) && len(args) == 3:
		change := changeIn(args[2])
		if row, field := fieldIn(args[2]); change == nil && field != nil {
			change = changeBefore(row, field, save)
		}
		if column, ok := inspect.StringConst(args[1]); ok && change != nil && !namesField(column, change.field) {
			return nil
		}
		return change
	}
	return nil
}

// namesField reports whether column is the column of the field, as is_used for IsUsed.
func namesField(column string, field *types.Var) bool {
	return strings.EqualFold(strings.ReplaceAll(column, "_", ""), field.Name())
}

// An amountChange is a calculation of the new amount in a field from the old amount in the same field.
type amountChange struct {
	row   ssa.Value // the variable with the row
	field *types.Var
	at    *ssa.BinOp
}

// changeIn returns the change that v is, as in user.Balance - amount, or nil.
func changeIn(v ssa.Value) *amountChange {
	sum, ok := engine.Origin(inspect.Unconverted(engine.Origin(v))).(*ssa.BinOp)
	if !ok || sum.Op != token.ADD && sum.Op != token.SUB {
		return nil
	}
	for _, part := range []ssa.Value{sum.X, sum.Y} {
		if row, field := fieldIn(part); field != nil {
			return &amountChange{row: row, field: field, at: sum}
		}
	}
	return nil
}

// fieldIn returns the field with an amount that v reads, and the variable with its row, or nil.
func fieldIn(v ssa.Value) (row ssa.Value, field *types.Var) {
	load, ok := engine.Origin(inspect.MadeFrom(v)).(*ssa.UnOp)
	if !ok {
		return nil, nil
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok {
		return nil, nil
	}
	if field, ok := engine.FieldVar(addr); ok && inspect.NamesAmount.Matches(field.Name()) && inspect.IsBasic(field.Type(), types.IsNumeric) {
		return engine.Origin(addr.X), field
	}
	return nil, nil
}

// changeBefore returns a change of the row that save writes, if the code stores the new amount in the row before. If only is
// not nil, the change must be in this field.
func changeBefore(row ssa.Value, only *types.Var, save *ssa.Call) *amountChange {
	if row.Referrers() == nil {
		return nil
	}
	for _, ref := range *row.Referrers() {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		field, ok := engine.FieldVar(addr)
		if !ok || only != nil && field != only {
			continue
		}
		for _, stored := range inspect.StoredIn(addr) {
			if change := changeIn(stored); change != nil && change.row == row && change.field == field && inspect.CanFollow(change.at, save) {
				return change
			}
		}
	}
	return nil
}

// examinesOld reports whether a condition of a query compares the row with the old amount, as in
// Where("balance = ?", user.Balance). The write then changes nothing if a different request changed the amount.
func examinesOld(fn *ssa.Function, change *amountChange) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && hasConditions.HasFunc(engine.CalleeOf(&call.Call)) && slices.ContainsFunc(inspect.ArgsOf(&call.Call), func(arg ssa.Value) bool {
			row, field := fieldIn(arg)
			return field == change.field && row == change.row
		})
	})
}

// readBefore returns the call in fn that reads the row of change from the database before the change, or nil.
func readBefore(fn *ssa.Function, change *amountChange) (read *ssa.Call) {
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if ok && readsRow.HasFunc(engine.CalleeOf(&call.Call)) && engine.Origin(inspect.ArgsOf(&call.Call)[1]) == change.row && engine.Dominates(call, change.at) {
			read = call
		}
		return read != nil
	})
	return read
}

// inTransaction reports whether the query of the call read can belong to a transaction: it starts with Begin, or with a
// parameter of the function.
func inTransaction(read *ssa.Call) bool {
	query := engine.Origin(read)
	for range engine.MaxSteps {
		switch x := query.(type) {
		case *ssa.Parameter, *ssa.FreeVar:
			return true
		case *ssa.Call:
			if beginsTransaction.HasFunc(engine.CalleeOf(&x.Call)) {
				return true
			}
			args := inspect.ArgsOf(&x.Call)
			if len(args) == 0 || !types.Identical(args[0].Type(), read.Type()) {
				return false
			}
			query = engine.Origin(args[0])
		default:
			return false
		}
	}
	return false
}

// SQLiteAnalyzer finds the packages that are a driver for SQLite, or that need one. An import does not show the packages
// that it needs if its types do not use them, so the analyzer exports a fact.
var SQLiteAnalyzer = &analysis.Analyzer{
	Name:       "gotchasqlite",
	Doc:        "finds the packages that use SQLite",
	FactTypes:  []analysis.Fact{new(facts.UsesSQLite)},
	ResultType: reflect.TypeFor[bool](),
	Run: func(pass *analysis.Pass) (any, error) {
		uses := slices.Contains(driversSQLite, pass.Pkg.Path()) || slices.ContainsFunc(pass.Pkg.Imports(), func(needed *types.Package) bool {
			return pass.ImportPackageFact(needed, new(facts.UsesSQLite))
		})
		if uses {
			pass.ExportPackageFact(new(facts.UsesSQLite))
		}
		return uses, nil
	},
}

// hasVersion reports whether the struct at the address row has a field for its version.
func hasVersion(row ssa.Value) bool {
	pointer, ok := row.Type().Underlying().(*types.Pointer)
	if !ok {
		return true
	}
	object, ok := pointer.Elem().Underlying().(*types.Struct)
	return !ok || slices.ContainsFunc(slices.Collect(object.Fields()), func(field *types.Var) bool { return namesVersion.Matches(field.Name()) })
}

// locksRows reports whether a text in capital letters is a statement, or an isolation level, that keeps other requests away.
func locksRows(text string) bool {
	return slices.ContainsFunc(locksInSQL, func(lock string) bool { return strings.Contains(text, lock) })
}

// usesLock reports whether fn or a function literal in it uses a lock: it calls a function with such a name, uses the type
// clause.Locking of gorm, has the text FOR UPDATE, or selects a strict isolation level.
func usesLock(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.AnonFuncs, usesLock) || engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if call, ok := instr.(ssa.CallInstruction); ok {
			if callee := engine.CalleeOf(call.Common()); callee != nil && namesLock.Matches(callee.Name()) && !noLock.Matches(callee.Name()) {
				return true
			}
		}
		if made, ok := instr.(ssa.Value); ok && inspect.TypeIs(made.Type(), "gorm.io/gorm/clause.Locking") {
			return true
		}
		return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
			if *operand == nil {
				return false
			}
			if level, ok := inspect.IntConst(*operand); ok && inspect.TypeIs((*operand).Type(), "database/sql.IsolationLevel") {
				return level >= int64(sql.LevelRepeatableRead)
			}
			text, _ := inspect.StringConst(*operand)
			text = strings.ToUpper(text)
			return locksRows(text) || inspect.TypeIs((*operand).Type(), "gorm.io/gorm/clause.Locking")
		})
	})
}
