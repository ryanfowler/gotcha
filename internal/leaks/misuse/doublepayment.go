package misuse

import (
	"go/token"
	"go/types"
	"iter"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// makesExpr matches the functions that make a part of a statement, as in gorm.Expr("balance + ?", amount).
var makesExpr = engine.NewFuncSet(map[string]string{"gorm.io/gorm github.com/jinzhu/gorm": "Expr"})

// namesState matches the columns that tell whether a request is complete, such as status, is_used, or paid_at.
var namesState = inspect.NameWords{
	Ends: inspect.Words("status state used claimed redeemed paid processed refunded completed credited"),
	Is:   inspect.Words("used_at claimed_at redeemed_at paid_at processed_at refunded_at completed_at credited_at"),
}

// CheckDoublePayments reports the functions that examine a state, change an amount, and then write the state:
//
//	db.QueryRow("SELECT status FROM orders WHERE id = $1", id).Scan(&status)
//	if status != "pending" { return errDone }
//	tx.Exec("UPDATE wallets SET balance = balance + $1 WHERE user_id = $2", amount, user)
//	tx.Exec("UPDATE orders SET status = 'paid' WHERE id = $1", id)
//
// Two requests at the same time both read the old state, so both change the amount. The rule is silent if the condition of
// the last statement has the state and the code examines the number of changed rows, which is 0 for the second request. It is also silent if the
// function examines a number of changed rows first, because this can stop the second request.
func CheckDoublePayments(c *inspect.Checker) {
	usesSQLite, _ := c.Pass.ResultOf[SQLiteAnalyzer].(bool)
	checkSavedStates(c, usesSQLite)
	if usesCockroach(c.Pass.Pkg) {
		return
	}
	c.EachNamedCall(func(fn *ssa.Function, write *ssa.Call, name string) {
		statement, ok := statementOf(write, name)
		if !ok {
			return
		}
		table, values, condition := statement.Assignments()
		for _, set := range values {
			column := set.Column
			limited := examinesRow(condition, column)
			if !namesState.Matches(column) || limited && !ignoresResult(write) {
				continue
			}
			reads := scansOf(c, fn, table, column)
			at := slices.IndexFunc(reads, func(read *amountRead) bool {
				return engine.Dominates(read.scan, write) &&
					!(inSQLTransaction(read.query) && (usesSQLite || slices.Contains(statement, "?")))
			})
			if at < 0 {
				continue
			}
			read := reads[at]
			change := amountChangeAfter(c, fn, read, write)
			if change == nil || !isExamined(read, change) || countsRowsBefore(change) || protectsRow(c, fn) || locksTable(c, table) {
				continue
			}
			emitDoublePayment(c, fn, strings.ToLower(column), limited, read.scan, change, write)
			return
		}
	})
}

// emitDoublePayment reports a change of an amount. limited is true if the write has a condition for the old state, but the code
// ignores the number of changed rows.
func emitDoublePayment(c *inspect.Checker, fn *ssa.Function, state string, limited bool, read, change, write *ssa.Call) {
	why := "without a condition for the old value, so two requests at the same time both change the amount; write the state first, with the old value in the condition, as in WHERE id = ? AND " + state + " = ?, and stop if this changes no row"
	if limited {
		why = "with a condition for the old value, but ignores the number of changed rows, so two requests at the same time both change the amount; write the state first, and stop if RowsAffected is 0"
	}
	c.Emit(fn, report.RuleDoublePayment, change.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"two requests at the same time change an amount two times",
		"the function reads "+state+" at "+c.At(read.Pos())+" and writes it at "+c.At(write.Pos())+" "+why,
		[]report.Evidence{
			{Pos: read.Pos(), Label: "both requests read the old state here"},
			{Pos: change.Pos(), Label: "each request changes the amount here", Kind: report.StepConflict},
			{Pos: write.Pos(), Label: "the new state does not stop the other request"},
		})
}

// checkSavedStates reports the same mistake in code that uses gorm:
//
//	db.First(&order, id)
//	if order.Status != "pending" { return errDone }
//	tx.Model(&wallet).Update("balance", gorm.Expr("balance + ?", order.Amount))
//	order.Status = "paid"
//	tx.Save(&order)
func checkSavedStates(c *inspect.Checker, usesSQLite bool) {
	c.EachNamedCall(func(fn *ssa.Function, write *ssa.Call, name string) {
		row, state, limited := stateWrittenBy(write, name)
		if row == nil || hasVersion(row) {
			return
		}
		var read, change *ssa.Call
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if ok && readsRow.HasFunc(engine.CalleeOf(&call.Call)) && engine.Origin(inspect.ArgsOf(&call.Call)[1]) == row && engine.Dominates(call, write) {
				read = call
			}
			return read != nil
		})
		if read == nil || usesSQLite && inTransaction(read) {
			return
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if ok && changesAmount(c, call) && engine.Dominates(read, call) && (inspect.CanFollow(call, write) || inspect.CanFollow(write, call)) {
				change = call
			}
			return change != nil
		})
		if change != nil && comparesField(read, change, row, state) && !countsRowsBefore(change) && !protectsRow(c, fn) {
			emitDoublePayment(c, fn, state.Name(), limited, read, change, write)
		}
	})
}

// stateWrittenBy returns the row and its field with a state that a call of gorm writes, or nil. limited is
// true if the call has a condition for the state. The result is nil if the code then examines the number of changed rows.
func stateWrittenBy(write *ssa.Call, name string) (row ssa.Value, state *types.Var, limited bool) {
	args := inspect.ArgsOf(&write.Call)
	switch {
	case savesRow.Has(name) && len(args) == 2:
		row = engine.Origin(args[1])
		if _, isAlloc := row.(*ssa.Alloc); !isAlloc {
			return nil, nil, false
		}
		for _, ref := range *row.Referrers() {
			addr, ok := ref.(*ssa.FieldAddr)
			if !ok {
				continue
			}
			if field, ok := engine.FieldVar(addr); ok && namesState.Matches(field.Name()) && slices.ContainsFunc(*addr.Referrers(), func(use ssa.Instruction) bool {
				store, ok := use.(*ssa.Store)
				return ok && store.Addr == addr && inspect.CanFollow(store, write)
			}) {
				state = field
			}
		}
	case savesText.Has(name) && len(args) == 3:
		column, ok := inspect.StringConst(args[1])
		if row = modelOf(args[0]); !ok || row == nil || !namesState.Matches(column) {
			return nil, nil, false
		}
		pointer, ok := row.Type().Underlying().(*types.Pointer)
		if !ok {
			return nil, nil, false
		}
		if object, ok := pointer.Elem().Underlying().(*types.Struct); ok {
			for field := range object.Fields() {
				if namesField(column, field) {
					state = field
				}
			}
		}
	}
	if state == nil {
		return nil, nil, false
	}
	limited = hasStateCondition(args[0], state, false)
	if limited && !readsOnlyError(write) || !limited && hasStateCondition(args[0], state, true) {
		return nil, nil, false
	}
	return row, state, limited
}

// modelOf returns the row that a query of gorm gets with Model, or nil.
func modelOf(query ssa.Value) ssa.Value {
	for call := range queryCalls(query) {
		if callee := engine.CalleeOf(&call.Call); callee != nil && callee.Name() == "Model" {
			return engine.Origin(inspect.ArgsOf(&call.Call)[1])
		}
	}
	return nil
}

// hasStateCondition reports whether a condition of a query of gorm names the column of the field. The result for a condition
// that is not constant is ifUnknown.
func hasStateCondition(query ssa.Value, state *types.Var, ifUnknown bool) bool {
	for call := range queryCalls(query) {
		if !hasConditions.HasFunc(engine.CalleeOf(&call.Call)) {
			continue
		}
		text, ok := inspect.StringConst(inspect.MadeFrom(inspect.ArgsOf(&call.Call)[1]))
		if !ok && ifUnknown || slices.ContainsFunc(strings.FieldsFunc(text, func(c rune) bool { return c != '_' && !unicode.IsLetter(c) }), func(word string) bool {
			return namesField(word, state) || namesVersion.Matches(word)
		}) {
			return true
		}
	}
	return false
}

// queryCalls gives the calls that make a query of gorm, the last one first.
func queryCalls(query ssa.Value) iter.Seq[*ssa.Call] {
	return func(yield func(*ssa.Call) bool) {
		for range engine.MaxSteps {
			call, ok := engine.Origin(query).(*ssa.Call)
			if !ok || engine.CalleeOf(&call.Call) == nil || !yield(call) {
				return
			}
			args := inspect.ArgsOf(&call.Call)
			if len(args) == 0 {
				return
			}
			query = args[0]
		}
	}
}

// comparesField reports whether the function examines the field of the row between the read and the change, or whether the read
// has a condition for it.
func comparesField(read, change *ssa.Call, row ssa.Value, state *types.Var) bool {
	if hasStateCondition(inspect.ArgsOf(&read.Call)[0], state, false) {
		return true
	}
	if row.Referrers() == nil { // a variable of the package
		return false
	}
	return slices.ContainsFunc(*row.Referrers(), func(ref ssa.Instruction) bool {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		field, _ := engine.FieldVar(addr)
		return field == state && slices.ContainsFunc(*addr.Referrers(), func(use ssa.Instruction) bool {
			load, ok := use.(*ssa.UnOp)
			return ok && inspect.CanFollow(read, load) && inspect.CanFollow(load, change) && isCompared(load)
		})
	})
}

// changesAmount reports whether a call of gorm adds a number to an amount in the database, or subtracts it.
func changesAmount(c *inspect.Checker, call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	if callee == nil {
		return false
	}
	name := c.FullName(callee)
	if makesExpr.Has(name) {
		text, _ := inspect.StringConst(inspect.ArgsOf(&call.Call)[0])
		words := strings.Fields(text)
		return len(words) > 2 && isAmount(words[0]) && (words[1] == "+" || words[1] == "-")
	}
	return changeWrittenBy(call, name) != nil
}

// countsRowsBefore reports whether the function always reads a number of changed rows before the change.
func countsRowsBefore(change *ssa.Call) bool {
	return engine.AnyInstr(change.Parent(), func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			return callee != nil && callee.Name() == "RowsAffected" && engine.Dominates(x, change)
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return ok && field.Name() == "RowsAffected" && engine.Dominates(x, change)
		}
		return false
	})
}

// isExamined reports whether a condition before the change possibly uses the value that the read stores, or is a part of the
// read.
func isExamined(read *amountRead, change *ssa.Call) bool {
	if read.to == nil {
		return true
	}
	return engine.AnyInstr(read.scan.Parent(), func(instr ssa.Instruction) bool {
		load, ok := instr.(*ssa.UnOp)
		if !ok || load.Op != token.MUL || !inspect.CanFollow(read.scan, load) || !inspect.CanFollow(load, change) {
			return false
		}
		if !engine.SameAddress(load.X, read.to) {
			part, ok := load.X.(*ssa.FieldAddr) // usedAt.Valid
			if !ok || !engine.SameAddress(part.X, read.to) {
				return false
			}
		}
		return isCompared(load)
	})
}

// isCompared reports whether a condition uses the value directly.
func isCompared(load *ssa.UnOp) bool {
	return slices.ContainsFunc(*load.Referrers(), func(use ssa.Instruction) bool {
		switch x := use.(type) {
		case *ssa.If:
			return true
		case *ssa.BinOp:
			return x.Op == token.EQL || x.Op == token.NEQ
		case *ssa.UnOp:
			return x.Op == token.NOT
		}
		return false
	})
}

// amountChangeAfter returns a call in fn after the read that adds a number to an amount in the database, or subtracts it. The
// function must do this change and the write together.
func amountChangeAfter(c *inspect.Checker, fn *ssa.Function, read *amountRead, write *ssa.Call) (change *ssa.Call) {
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || engine.CalleeOf(&call.Call) == nil || !engine.Dominates(read.scan, call) || !inspect.CanFollow(call, write) && !inspect.CanFollow(write, call) {
			return false
		}
		statement, ok := statementOf(call, c.FullName(engine.CalleeOf(&call.Call)))
		if !ok {
			return false
		}
		table, values, _ := statement.Assignments()
		for _, set := range values {
			if isAmount(set.Column) && !namesCart.Matches(table) && slices.Contains(set.Value, set.Column) &&
				(slices.Contains(set.Value, "+") || slices.Contains(set.Value, "-")) {
				change = call
			}
		}
		return change != nil
	})
	return change
}
