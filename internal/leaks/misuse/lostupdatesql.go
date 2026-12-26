package misuse

import (
	"go/token"
	"go/types"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// namesAmountColumn matches the other names of a column with an amount that many requests change, in more than one language.
var namesAmountColumn = inspect.NameWords{Ends: inspect.Words("qty funds seats escrow saldo stok")}

// isAmount reports whether a column has an amount that many requests change.
func isAmount(column string) bool {
	return inspect.NamesAmount.Matches(column) || namesAmountColumn.Matches(column)
}

// namesCart matches the tables that only one person changes, where a lost change has no effect on money or on a stock.
var namesCart = inspect.NameWords{Contains: inspect.Words("cart basket")}

// checkSQLUpdates reports the changes of an amount with SQL statements that a different request can overwrite:
//
//	tx.QueryRow("SELECT balance FROM accounts WHERE id = $1", id).Scan(&balance)
//	tx.Exec("UPDATE accounts SET balance = $1 WHERE id = $2", balance-amount, id)
func checkSQLUpdates(c *inspect.Checker, usesSQLite bool) {
	if usesCockroach(c.Pass.Pkg) {
		return
	}
	c.EachNamedCall(func(fn *ssa.Function, write *ssa.Call, name string) {
		statement, ok := statementOf(write, name)
		if !ok {
			return
		}
		args, ok := inspect.VariadicArgs(&write.Call)
		if !ok {
			return
		}
		table, values, condition := statement.Assignments()
		for _, set := range values {
			column := set.Column
			index := statement.ArgumentAt(set.Value)
			if index < 0 || index >= len(args) || !isAmount(column) || namesCart.Matches(table) || examinesRow(condition, column) {
				continue
			}
			reads := scansOf(c, fn, table, column)
			if len(reads) == 0 {
				continue
			}
			read, change := calculatedFrom(args[index], reads, 0)
			if read == nil || !inspect.CanFollow(change, write) || writesOtherRow(read.query, statement, condition, args) || protectsRow(c, fn) || locksTable(c, table) ||
				inSQLTransaction(read.query) && (usesSQLite || slices.Contains(statement, "?")) {
				continue
			}
			c.Emit(fn, report.RuleLostUpdate, write.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"two requests at the same time lose one change",
				"the function reads "+strings.ToLower(column)+" at "+c.At(read.scan.Pos())+" and writes the new amount later, so a request that changes the row between them loses its change; let the database calculate, as in SET amount = amount - $1, or lock the row with SELECT ... FOR UPDATE in a transaction",
				[]report.Evidence{
					{Pos: read.scan.Pos(), Label: "the function reads the amount here"},
					{Pos: change.Pos(), Label: "the function calculates the new amount here"},
					{Pos: write.Pos(), Label: "the new amount replaces the amount in the database here", Kind: report.StepConflict},
				})
			return
		}
	})
}

// usesCockroach reports whether pkg uses CockroachDB, whose transactions are always strict.
func usesCockroach(pkg *types.Package) bool {
	return slices.ContainsFunc(pkg.Imports(), func(needed *types.Package) bool { return strings.Contains(needed.Path(), "cockroach") })
}

// examinesRow reports whether the condition of an UPDATE compares the old amount or a version of the row. The write then
// changes nothing if a different request changed the row.
func examinesRow(condition inspect.SQLStatement, column string) bool {
	return slices.ContainsFunc(condition, func(token string) bool {
		return token == column || namesVersion.Matches(token) || strings.HasPrefix(token, "UPDATED")
	})
}

// An amountRead is a Scan that stores a column with an amount or a state.
type amountRead struct {
	scan, query *ssa.Call
	to          ssa.Value // the address of the variable that gets the amount, or nil if only the condition of the read has the column
}

// scansOf returns the calls in fn that read the column of one row of the table, or that have it in their condition. It knows no table with a name in quotes.
func scansOf(c *inspect.Checker, fn *ssa.Function, table, column string) (reads []*amountRead) {
	engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		scan, ok := instr.(*ssa.Call)
		if !ok || !scansColumns.HasFunc(engine.CalleeOf(&scan.Call)) {
			return false
		}
		_, row := inspect.MethodCall(&scan.Call)
		query, ok := engine.Origin(row).(*ssa.Call)
		if !ok || engine.CalleeOf(&query.Call) == nil {
			return false
		}
		statement, ok := statementOf(query, c.FullName(engine.CalleeOf(&query.Call)))
		if !ok {
			return false
		}
		names, from := statement.SelectedColumns()
		args, ok := inspect.VariadicArgs(&scan.Call)
		tables, condition := from.CutBefore("WHERE")
		if !ok || len(args) != len(names) || table == "x" || !slices.Contains(tables, table) {
			return false
		}
		if at := slices.Index(names, column); at >= 0 {
			reads = append(reads, &amountRead{scan, query, inspect.MadeFrom(args[at])})
		} else if slices.Contains(condition, column) {
			reads = append(reads, &amountRead{scan: scan, query: query})
		}
		return false
	})
	return reads
}

// calculatedFrom returns the read whose amount v is after an addition or a subtraction, and this calculation. It returns nil
// for a value that does not depend on one of the reads.
func calculatedFrom(v ssa.Value, reads []*amountRead, depth int) (*amountRead, *ssa.BinOp) {
	if depth > 6 {
		return nil, nil
	}
	switch x := engine.Origin(inspect.Unconverted(inspect.MadeFrom(v))).(type) {
	case *ssa.BinOp:
		if x.Op != token.ADD && x.Op != token.SUB {
			return nil, nil
		}
		for _, part := range []ssa.Value{x.X, x.Y} {
			if load, ok := engine.Origin(inspect.Unconverted(engine.Origin(part))).(*ssa.UnOp); ok && load.Op == token.MUL {
				for _, read := range reads {
					if engine.SameAddress(load.X, read.to) && engine.Dominates(read.scan, x) {
						return read, x
					}
				}
			}
			if read, change := calculatedFrom(part, reads, depth+1); read != nil {
				return read, change
			}
		}
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if read, change := calculatedFrom(edge, reads, depth+1); read != nil {
				return read, change
			}
		}
	case *ssa.UnOp:
		if x.Op != token.MUL {
			return nil, nil
		}
		var read *amountRead
		var change *ssa.BinOp
		engine.AnyInstr(x.Parent(), func(instr ssa.Instruction) bool {
			if store, ok := instr.(*ssa.Store); ok && engine.SameAddress(store.Addr, x.X) && inspect.CanFollow(store, x) {
				read, change = calculatedFrom(store.Val, reads, depth+1)
			}
			return read != nil
		})
		return read, change
	}
	return nil, nil
}

// writesOtherRow reports whether the query and the write with the condition find their rows by the same column, but with two
// different parameters of the function, as in a copy from one account to another.
func writesOtherRow(query *ssa.Call, write, condition inspect.SQLStatement, writeArgs []ssa.Value) bool {
	text, _ := inspect.StringConst(query.Call.Args[len(query.Call.Args)-2])
	read, _ := inspect.ParseSQL(text)
	_, from := read.SelectedColumns()
	_, readCondition := from.CutBefore("WHERE")
	readArgs, ok := inspect.VariadicArgs(&query.Call)
	if !ok || len(condition) != 3 || len(readCondition) != 3 || !slices.Equal(condition[:2], readCondition[:2]) {
		return false
	}
	parameter := func(statement, part inspect.SQLStatement, args []ssa.Value) *ssa.Parameter {
		index := statement.ArgumentAt(part)
		if index < 0 || index >= len(args) {
			return nil
		}
		p, _ := inspect.MadeFrom(args[index]).(*ssa.Parameter)
		return p
	}
	source, to := parameter(read, readCondition[2:], readArgs), parameter(write, condition[2:], writeArgs)
	return source != nil && to != nil && source != to
}

// protectsRow reports whether fn, or a function of the package that calls it, uses a lock.
func protectsRow(c *inspect.Checker, fn *ssa.Function) bool {
	frame := engine.Frame(fn)
	return usesLock(frame) || slices.ContainsFunc(c.Prog.Funcs, func(caller *ssa.Function) bool {
		return engine.AnyInstr(caller, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			return ok && call.Common().StaticCallee() == frame
		}) && usesLock(engine.Frame(caller))
	})
}

// locksTable reports whether a function of the package locks rows of the table, as in SELECT ... FROM accounts ... FOR UPDATE. The
// name of the table has capital letters. A function of a different package can call it before the write.
func locksTable(c *inspect.Checker, table string) bool {
	return slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool {
		return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			return slices.ContainsFunc(instr.Operands(nil), func(operand *ssa.Value) bool {
				if *operand == nil {
					return false
				}
				text, _ := inspect.StringConst(*operand)
				text = strings.ToUpper(text)
				return locksRows(text) && slices.Contains(strings.FieldsFunc(text, func(c rune) bool { return c != '_' && !unicode.IsLetter(c) && !unicode.IsDigit(c) }), table)
			})
		})
	})
}

// inSQLTransaction reports whether the query is a part of a transaction, or possibly of one, as for a connection.
func inSQLTransaction(query *ssa.Call) bool {
	_, on := inspect.MethodCall(&query.Call)
	return on != nil && !engine.PointsTo(on.Type(), "database/sql.DB") && !engine.PointsTo(on.Type(), "github.com/jmoiron/sqlx.DB")
}
