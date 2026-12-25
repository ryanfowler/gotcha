package misuse

import (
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
	savesRow          = engine.NewFuncSet(map[string]string{bothGorms: "Save Updates"})
	savesText         = engine.NewFuncSet(map[string]string{bothGorms: "Update UpdateColumn"})
	beginsTransaction = engine.NewFuncSet(map[string]string{bothGorms: "Begin BeginTx"})
	// namesAmount matches the names of fields with an amount that many requests change.
	namesAmount = inspect.NameWords{Ends: inspect.Words("balance stock quantity inventory credit credits points coins")}
	// namesLock matches the names of functions that keep other requests away, and of a field for the version of a row.
	namesLock = inspect.NameWords{Contains: inspect.Words("lock mutex"), Is: inspect.Words("version")}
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
	c.EachNamedCall(func(fn *ssa.Function, save *ssa.Call, name string) {
		var change *amountChange
		switch {
		case savesRow.Has(name):
			change = changeBefore(save)
		case savesText.Has(name):
			if args := inspect.ArgsOf(&save.Call); len(args) == 3 {
				change = changeIn(args[2])
			}
		}
		if change == nil || hasVersion(change.row) {
			return
		}
		read := readBefore(fn, change)
		if read == nil || usesLock(engine.Frame(fn)) || usesSQLite && inTransaction(read) {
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
		load, ok := engine.Origin(part).(*ssa.UnOp)
		if !ok {
			continue
		}
		addr, ok := load.X.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		if field, ok := engine.FieldVar(addr); ok && namesAmount.Matches(field.Name()) && inspect.IsBasic(field.Type(), types.IsNumeric) {
			return &amountChange{row: engine.Origin(addr.X), field: field, at: sum}
		}
	}
	return nil
}

// changeBefore returns a change of the row that save writes, if the code always stores the new amount in the row before.
func changeBefore(save *ssa.Call) *amountChange {
	args := inspect.ArgsOf(&save.Call)
	if len(args) != 2 {
		return nil
	}
	row := engine.Origin(args[1])
	if row.Referrers() == nil {
		return nil
	}
	for _, ref := range *row.Referrers() {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		for _, stored := range inspect.StoredIn(addr) {
			change := changeIn(stored)
			if field, ok := engine.FieldVar(addr); ok && change != nil && change.row == row && change.field == field && inspect.CanFollow(change.at, save) {
				return change
			}
		}
	}
	return nil
}

// readBefore returns the call in fn that reads the row of change from the database before the change, or nil.
func readBefore(fn *ssa.Function, change *amountChange) (read *ssa.Call) {
	inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if ok && readsRow.HasFunc(inspect.CalleeOf(&call.Call)) && engine.Origin(inspect.ArgsOf(&call.Call)[1]) == change.row && engine.Dominates(call, change.at) {
			read = call
		}
		return read != nil
	})
	return read
}

// inTransaction reports whether the query of the call read can belong to a transaction: it starts with Begin, or with a
// parameter of the function.
func inTransaction(read *ssa.Call) bool {
	for query := engine.Origin(read); ; {
		call, ok := query.(*ssa.Call)
		if !ok {
			_, parameter := query.(*ssa.Parameter)
			_, captured := query.(*ssa.FreeVar)
			return parameter || captured
		}
		args := inspect.ArgsOf(&call.Call)
		if len(args) == 0 || beginsTransaction.HasFunc(inspect.CalleeOf(&call.Call)) {
			return true
		}
		query = engine.Origin(args[0])
	}
}

// SQLiteAnalyzer finds the packages that are a driver for SQLite, or that need one. An import does not show the packages
// that it needs if its types do not use them, so the analyzer exports a fact.
var SQLiteAnalyzer = &analysis.Analyzer{
	Name:       "gotchasqlite",
	Doc:        "finds the packages that use SQLite",
	FactTypes:  []analysis.Fact{new(facts.UsesSQLite)},
	ResultType: reflect.TypeFor[bool](),
	Run: func(pass *analysis.Pass) (any, error) {
		uses := pass.Pkg.Name() == "sqlite" || slices.ContainsFunc(pass.Pkg.Imports(), func(needed *types.Package) bool {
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
	return !ok || slices.ContainsFunc(slices.Collect(object.Fields()), func(field *types.Var) bool { return namesLock.Matches(field.Name()) })
}

// usesLock reports whether fn or a function literal in it uses a lock: it calls a function with such a name, uses the type
// clause.Locking of gorm, or has the text FOR UPDATE.
func usesLock(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.AnonFuncs, usesLock) || inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if call, ok := instr.(ssa.CallInstruction); ok {
			if callee := inspect.CalleeOf(call.Common()); callee != nil && namesLock.Matches(callee.Name()) {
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
			text, _ := inspect.StringConst(*operand)
			return strings.Contains(strings.ToUpper(text), "FOR UPDATE") || strings.EqualFold(text, "serializable") || inspect.TypeIs((*operand).Type(), "gorm.io/gorm/clause.Locking")
		})
	})
}
