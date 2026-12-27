package inspect

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells what ends a statement that a sql.Conn made. database/sql does not keep a list of such statements: only the method Close of
// the statement, and the end of the connection of the driver, end it. The method Close of the sql.Conn gives the connection back to the
// pool. The connection ends if the code also closes the database, before or after this, or if the function of Raw gives driver.ErrBadConn or
// panics.

// The conditions so that a statement of a sql.Conn stays open.
const (
	// SetMaxIdleConns and SetConnMaxLifetime change this.
	doubtPool     = "The pool keeps the connection after the close of the sql.Conn: only the end of the connection ends the statement."
	doubtClose    = "The function literal does not close the database: this also ends the connection and its statements."
	doubtDatabase = "The database that the function closes is not the one of the connection."
	doubtRaw      = "The function of Raw does not give driver.ErrBadConn, and does not panic: this ends the connection and its statements."
)

// inspectPooled adds the ends of the statement a, which conn made, and the conditions about the end of the connection. If the function closes
// only the database, the connection stays open: then, the finding is about the connection.
func (a *Acquisition) inspectPooled(fn *ssa.Function, conn ssa.Value) {
	a.Assumes = append(a.Assumes, doubtPool)
	db := databaseOf(conn)
	var examine func(in *ssa.Function, literals []*ssa.MakeClosure)
	examine = func(in *ssa.Function, literals []*ssa.MakeClosure) {
		engine.AnyInstr(in, func(instr ssa.Instruction) bool {
			if literal, ok := instr.(*ssa.MakeClosure); ok {
				examine(literal.Fn.(*ssa.Function), append(slices.Clip(literals), literal))
				return false
			}
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				return false
			}
			switch callee, args := call.Common().StaticCallee(), call.Common().Args; {
			case engine.SSAFuncIs(callee, "(*database/sql.DB).Close"):
				if same, known := sameObject(args[0], db); !known {
					a.assumeOnce(doubtDatabase)
				} else if same {
					if runs := surelyRuns(call, literals, db); runs != nil {
						a.AddRelease(runs, nil)
					} else {
						a.assumeOnce(doubtClose)
					}
				}
			case engine.SSAFuncIs(callee, "(*database/sql.Conn).Raw"):
				if same, known := sameObject(args[0], conn); (same || !known) && !onlyGivesNil(args[1]) {
					a.assumeOnce(doubtRaw)
				}
			}
			return false
		})
	}
	examine(fn, nil)
}

// surelyRuns returns the instruction of the outermost function that surely runs call. The last of literals has call, and each other one makes
// the next one. It returns nil if a run of a literal possibly does not get to call. A test for a nil db is no such run.
func surelyRuns(call ssa.CallInstruction, literals []*ssa.MakeClosure, db ssa.Value) ssa.CallInstruction {
	for _, literal := range slices.Backward(literals) {
		if IsGo(call) || !onEachRun(literal.Fn.(*ssa.Function), call, db) {
			return nil
		}
		if call = SoleCallOf(literal); call == nil {
			return nil
		}
	}
	if IsGo(call) {
		return nil
	}
	return call
}

// onEachRun reports whether each run of fn that returns gets to instr, if db is not nil.
func onEachRun(fn *ssa.Function, instr ssa.Instruction, db ssa.Value) bool {
	var ofNil []Edge
	engine.AnyInstr(fn, func(test ssa.Instruction) bool {
		if compare, ok := test.(*ssa.BinOp); ok && engine.IsNilConst(compare.Y) {
			if same, _ := sameObject(compare.X, db); same {
				ofNil = append(ofNil, NilCheckEdges(compare.X, true)...)
			}
		}
		return false
	})
	first := fn.Blocks[0].Instrs[0]
	return first == instr || !engine.AnyInstr(fn, func(end ssa.Instruction) bool {
		ret, ok := end.(*ssa.Return)
		return ok && ret.Block() != fn.Recover && (ret == first || engine.Reaches(first, ret, func(x ssa.Instruction) bool { return x == instr },
			func(from, to *ssa.BasicBlock) bool { return slices.Contains(ofNil, Edge{from, to}) }))
	})
}

func (a *Acquisition) assumeOnce(doubt string) {
	if !slices.Contains(a.Assumes, doubt) {
		a.Assumes = append(a.Assumes, doubt)
	}
}

// databaseOf returns the *sql.DB that gave conn, or nil if the code does not show it.
func databaseOf(conn ssa.Value) ssa.Value {
	if result, ok := engine.Origin(conn).(*ssa.Extract); ok {
		if made, ok := result.Tuple.(*ssa.Call); ok && engine.SSAFuncIs(made.Call.StaticCallee(), "(*database/sql.DB).Conn") {
			return made.Call.Args[0]
		}
	}
	return nil
}

// sameObject reports whether v and other are the same object. known is false if the code does not show this. Two parameters, and the results
// of two calls, are different objects.
func sameObject(v, other ssa.Value) (same, known bool) {
	if other == nil {
		return false, false
	}
	v, other = engine.Origin(v), engine.Origin(other)
	if SameOrigin(v, other) {
		return true, true
	}
	return false, isOneObject(v) && isOneObject(other)
}

// isOneObject reports whether v is a parameter or the result of a call, and not a choice or the content of a variable.
func isOneObject(v ssa.Value) bool {
	switch v.(type) {
	case *ssa.Parameter, *ssa.Extract, *ssa.Call:
		return true
	}
	return false
}

// onlyGivesNil reports whether v is a function literal that always returns nil. Each instruction must be one that cannot panic.
func onlyGivesNil(v ssa.Value) bool {
	v = engine.Origin(v)
	if closure, ok := v.(*ssa.MakeClosure); ok {
		v = closure.Fn
	}
	fn, ok := v.(*ssa.Function)
	return ok && len(fn.Blocks) > 0 && !engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.DebugRef, *ssa.Jump, *ssa.If, *ssa.Extract, *ssa.Alloc, *ssa.MakeInterface:
			return false
		case *ssa.TypeAssert:
			return !x.CommaOk
		case *ssa.UnOp:
			return x.Op != token.MUL || !isVariable(x.X)
		case *ssa.Store:
			return !isVariable(x.Addr)
		case *ssa.Return:
			return !engine.IsNilConst(x.Results[0])
		}
		return true
	})
}

// isVariable reports whether addr is the address of a local or a captured variable, which is never nil.
func isVariable(addr ssa.Value) bool {
	switch addr.(type) {
	case *ssa.Alloc, *ssa.FreeVar:
		return true
	}
	return false
}
