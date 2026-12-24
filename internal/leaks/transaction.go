package leaks

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A write through the database, and not through the open transaction, is not a part of the
// transaction:
//
//	tx, err := s.db.Begin()
//	...
//	tx.Exec("UPDATE accounts ...")
//	s.db.Exec("INSERT INTO transfers ...") // stays after a rollback
//	return tx.Commit()
//
// The write also needs a second connection. It waits forever if the transaction has the last
// connection of the pool, or a lock that the write needs.

// databaseTypes maps the type of a database to the names of its methods.
var databaseTypes = map[string]struct{ begin, write []string }{
	"database/sql.DB": {
		begin: []string{"Begin", "BeginTx"},
		write: []string{"Exec", "ExecContext"},
	},
	"github.com/jmoiron/sqlx.DB": {
		begin: []string{"Beginx", "BeginTxx", "MustBegin", "MustBeginTx"},
		write: []string{"NamedExec", "NamedExecContext", "MustExec", "MustExecContext"},
	},
	"github.com/jackc/pgx/v5/pgxpool.Pool": {
		begin: []string{"Begin", "BeginTx"},
		write: []string{"Exec", "CopyFrom", "SendBatch"},
	},
	"github.com/jackc/pgx/v4/pgxpool.Pool": {
		begin: []string{"Begin", "BeginTx"},
		write: []string{"Exec", "CopyFrom", "SendBatch"},
	},
	gormDB: {
		begin: []string{"Begin"},
		write: []string{"Create", "CreateInBatches", "Save", "Update", "Updates", "UpdateColumn", "UpdateColumns", "Delete", "FirstOrCreate", "Exec"},
	},
}

const gormDB = "gorm.io/gorm.DB"

// database tells which database a value is: the value or the function base, and then the
// fields of path.
type database struct {
	base any // an ssa.Value, or the *ssa.Function that returns the database
	path string
}

// databaseOf returns the database v. The method of an embedded database is one of the outer
// database. A gorm call such as db.Where(x) gives the same database.
func databaseOf(v ssa.Value) database {
	v = engine.Origin(v)
	switch x := v.(type) {
	case *ssa.UnOp:
		if x.Op != token.MUL {
			break
		}
		if db := databaseAt(x.X); db.base != nil {
			return db
		}
	case *ssa.FieldAddr:
		return fieldOf(x)
	case *ssa.Call:
		callee := x.Call.StaticCallee()
		switch {
		case callee == nil:
		case databaseType(callee) == gormDB && !slices.Contains(databaseTypes[gormDB].begin, callee.Name()):
			return databaseOf(x.Call.Args[0])
		case len(x.Call.Args) == 0:
			return database{base: callee}
		}
	}
	return database{base: v}
}

// databaseAt returns the database in the package variable or the field at addr. The result has no
// base if addr is a different address.
func databaseAt(addr ssa.Value) database {
	switch addr := addr.(type) {
	case *ssa.Global:
		return database{base: addr}
	case *ssa.FieldAddr:
		return fieldOf(addr)
	}
	return database{}
}

func fieldOf(addr *ssa.FieldAddr) database {
	db := databaseOf(addr.X)
	if field, ok := engine.FieldVar(addr); ok && !(field.Embedded() && databaseTypes[typeName(field.Type())].begin != nil) {
		db.path += "." + field.Name()
	}
	return db
}

// databaseType returns the type of a database if fn is one of its methods, or "".
func databaseType(fn *ssa.Function) string {
	recv := fn.Signature.Recv()
	if recv == nil {
		return ""
	}
	for name := range databaseTypes {
		if typeIs(recv.Type(), name) {
			return name
		}
	}
	return ""
}

func typeName(t types.Type) string {
	if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
		t = ptr.Elem()
	}
	return types.TypeString(types.Unalias(t), nil)
}

// typeIs reports whether one of names is the typeName of t. It does not build that text.
func typeIs(t types.Type, names ...string) bool {
	if ptr, ok := types.Unalias(t).(*types.Pointer); ok {
		t = ptr.Elem()
	}
	t = types.Unalias(t)
	return slices.ContainsFunc(names, func(name string) bool { return engine.TypeIs(t, name) })
}

// noWrite matches the first words of the SQL statements that do not change data.
var noWrite = nameWords{is: words("select pragma set analyze vacuum show lock notify explain")}

// isReadStatement reports whether an SQL statement does not change data.
func isReadStatement(statement string) bool {
	first := firstWord(strings.TrimSpace(statement))
	if !strings.EqualFold(first, "with") {
		return noWrite.matches(first)
	}
	// The statement comes after the parts in parentheses: WITH a AS (...), b AS (...) SELECT ...
	statement, _, _ = strings.Cut(statement, ";")
	_, rest, ok := strings.Cut(statement, ")")
	for ; ok; _, rest, ok = strings.Cut(rest, ")") {
		if strings.EqualFold(firstWord(strings.TrimSpace(rest)), "select") {
			return true
		}
	}
	return false
}

// directWrite returns the database that call changes.
func directWrite(call *ssa.Call) (database, bool) {
	callee := call.Call.StaticCallee()
	if callee == nil || !slices.Contains(databaseTypes[databaseType(callee)].write, callee.Name()) {
		return database{}, false
	}
	for _, arg := range call.Call.Args[1:] {
		if k, ok := arg.(*ssa.Const); ok && k.Value != nil && k.Value.Kind() == constant.String && isReadStatement(constant.StringVal(k.Value)) {
			return database{}, false
		}
	}
	return databaseOf(call.Call.Args[0]), true
}

// maxWriteDepth is the number of calls between the transaction and the write.
const maxWriteDepth = 2

// writesTo returns the call that changes db if call runs: call itself, or a call in a
// function of this package.
func writesTo(call *ssa.Call, db database, depth int) *ssa.Call {
	if written, ok := directWrite(call); ok {
		if written == db {
			return call
		}
		return nil
	}
	callee := call.Call.StaticCallee()
	if callee == nil || depth == maxWriteDepth {
		return nil
	}
	inner, ok := db.in(call, callee)
	if !ok {
		return nil
	}
	for _, b := range callee.Blocks {
		for _, instr := range b.Instrs {
			next, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			for _, d := range inner {
				if write := writesTo(next, d, depth+1); write != nil {
					return write
				}
			}
		}
	}
	return nil
}

// in returns the names of db in the function callee that call runs.
func (db database) in(call *ssa.Call, callee *ssa.Function) ([]database, bool) {
	var out []database
	switch db.base.(type) {
	case *ssa.Global, *ssa.Function:
		out = append(out, db)
	}
	for i, arg := range call.Call.Args {
		outer := databaseOf(arg)
		rest, ok := strings.CutPrefix(db.path, outer.path)
		if ok && outer.base == db.base && (rest == "" || rest[0] == '.') && i < len(callee.Params) {
			out = append(out, database{callee.Params[i], rest})
		} else if isTransaction(arg.Type()) {
			return nil, false // the function can use the transaction for some of its work
		}
	}
	return out, len(out) > 0
}

func isTransaction(t types.Type) bool {
	return typeIs(t, "database/sql.Tx", "github.com/jmoiron/sqlx.Tx", "github.com/jackc/pgx/v5.Tx", "github.com/jackc/pgx/v4.Tx", gormDB)
}

// checkTransactions reports the writes to a database while the function has an open
// transaction of the same database.
func (c *checker) checkTransactions() {
	for _, fn := range c.prog.Funcs {
		if c.skip(fn.Pos()) {
			continue
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || call.Call.StaticCallee() == nil {
					continue
				}
				callee := call.Call.StaticCallee()
				kind := databaseType(callee)
				switch {
				case slices.Contains(databaseTypes[kind].begin, callee.Name()):
					c.checkTransaction(fn, call)
				case kind == gormDB && callee.Name() == "Transaction" && len(call.Call.Args) > 1:
					if body, ok := call.Call.Args[1].(*ssa.MakeClosure); ok {
						c.reportOutside(body.Fn.(*ssa.Function), call, func(*ssa.Call) bool { return true })
					} else if body, ok := call.Call.Args[1].(*ssa.Function); ok {
						c.reportOutside(body, call, func(*ssa.Call) bool { return true })
					}
				}
			}
		}
	}
}

// checkTransaction reports the writes between the call begin and the commit.
func (c *checker) checkTransaction(fn *ssa.Function, begin *ssa.Call) {
	var commits, ends []ssa.Instruction
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			callee := calleeOf(&call.Call)
			if callee == nil || callee.Name() != "Commit" && callee.Name() != "Rollback" || !isResultOf(receiverOf(&call.Call), begin) {
				continue
			}
			ends = append(ends, call)
			if callee.Name() == "Commit" {
				commits = append(commits, call)
			}
		}
	}
	c.reportOutside(fn, begin, func(call *ssa.Call) bool {
		return engine.Dominates(begin, call) &&
			slices.ContainsFunc(commits, func(commit ssa.Instruction) bool { return engine.MayPrecede(call, commit, begin) }) &&
			!slices.ContainsFunc(ends, func(end ssa.Instruction) bool { return engine.MayPrecede(end, call, begin) })
	})
}

func receiverOf(call *ssa.CallCommon) ssa.Value {
	if call.IsInvoke() {
		return call.Value
	}
	if len(call.Args) == 0 {
		return nil
	}
	return call.Args[0]
}

// isResultOf reports whether v is the first result of call.
func isResultOf(v ssa.Value, call *ssa.Call) bool {
	for v != nil {
		v = contextValue(v)
		switch x := v.(type) {
		case *ssa.Extract:
			return x.Tuple == call && x.Index == 0
		case *ssa.UnOp: // the transaction in a sqlx.Tx
			addr, ok := x.X.(*ssa.FieldAddr)
			if !ok {
				return false
			}
			v = addr.X
		default:
			return v == call
		}
	}
	return false
}

// replacedBefore reports whether the function of call can give the variable of the database db a
// new value before call, while the transaction of begin is open. The new value is usually the
// transaction, and then the write is a part of it:
//
//	original := DB
//	DB = tx
//	err := library.Save()
//	DB = original
func replacedBefore(call, begin *ssa.Call, db database) bool {
	fn := call.Parent()
	return slices.ContainsFunc(fn.Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && databaseAt(store.Addr) == db && engine.MayPrecede(store, call, begin) &&
				(fn != begin.Parent() || engine.MayPrecede(begin, store, nil))
		})
	})
}

// locksBefore reports whether the function can take a lock before write that the database db
// releases at the end of the transaction of begin, as in "SELECT pg_advisory_xact_lock(1)". Code often
// takes this lock only if the database is PostgreSQL. The
// transaction can then have only the purpose to hold this lock, and the write outside of it is
// intended.
func locksBefore(begin, write *ssa.Call, db database) bool {
	return slices.ContainsFunc(write.Parent().Blocks, func(b *ssa.BasicBlock) bool {
		return slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if !ok {
				return false
			}
			if begin.Parent() == call.Parent() && !engine.MayPrecede(begin, call, nil) {
				return false // the lock of an earlier transaction
			}
			tx := receiverOf(&call.Call)
			return tx != nil && isTransaction(tx.Type()) && databaseOf(tx) != db && engine.MayPrecede(call, write, nil) &&
				slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
					k, ok := arg.(*ssa.Const)
					return ok && k.Value != nil && k.Value.Kind() == constant.String && strings.Contains(constant.StringVal(k.Value), "advisory_xact_lock")
				})
		})
	})
}

// reportOutside reports the first call in fn that is open, and that changes the database of
// the transaction that starts at begin.
func (c *checker) reportOutside(fn *ssa.Function, begin *ssa.Call, open func(*ssa.Call) bool) {
	db := databaseOf(begin.Call.Args[0])
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok || call == begin {
				continue
			}
			write := writesTo(call, db, 0)
			if write == nil || !open(call) || replacedBefore(call, begin, db) || locksBefore(begin, call, db) {
				continue
			}
			evidence := []report.Evidence{
				{Pos: begin.Pos(), Label: "the transaction starts here", Kind: report.StepConflict},
				{Pos: call.Pos(), Label: "this write does not use the transaction", Kind: report.StepConflict},
			}
			if write != call {
				evidence[1].Label = "the function writes to the database here, with no transaction"
				evidence = append(evidence, report.Evidence{Pos: write.Pos(), Label: "this write does not use the transaction"})
			}
			c.emit(fn, report.RuleOutsideTransaction, call.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
				"a write is not a part of the open transaction",
				"the code writes to the database while its transaction from "+c.at(begin.Pos())+" is open; the write stays if the transaction rolls back, and it can wait forever for a lock or for a connection; use the transaction",
				evidence)
			return
		}
	}
}
