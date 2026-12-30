package resource

import (
	"go/constant"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// The changes of a transaction become permanent only if the commit succeeds. It fails for
// example if the connection is lost, if the context ended, or if a different transaction
// changed the same data:
//
//	tx.Exec("UPDATE accounts ...")
//	tx.Commit()
//	return nil // possibly nothing changed

// commitMethods maps the name of a method that commits a transaction to the names of the
// methods that cancel it. A type with both is a transaction.
var commitMethods = map[string][]string{
	"Commit":            {"Rollback", "Discard"},
	"CommitTransaction": {"AbortTransaction"},
}

// CheckCommits reports a commit whose error the code ignores, if the transaction can change
// data.
func CheckCommits(c *inspect.Checker) {
	c.EachInstr(func(fn *ssa.Function, instr ssa.Instruction) {
		commit, ok := instr.(ssa.CallInstruction)
		if !ok || !isCommit(commit.Common()) {
			return
		}
		if call, ok := commit.(*ssa.Call); ok && isUsed(call) {
			return
		}
		if tx := inspect.ReceiverOf(commit.Common()); !onlyReadsData(commit, tx) && !hasReadOnlyOption(fn) && !readsGormError(fn, commit, tx) {
			reportCommit(c, fn, commit)
		}
	})
}

// isCommit reports whether a call commits a transaction and gives an error.
func isCommit(call *ssa.CallCommon) bool {
	name, tx := inspect.MethodCall(call)
	cancels := commitMethods[name]
	if cancels == nil {
		return false
	}
	if inspect.TypeIs(tx.Type(), gormDB) {
		return true // the result has the field Error
	}
	results := call.Signature().Results()
	return results.Len() == 1 && inspect.IsError(results.At(0).Type()) && slices.ContainsFunc(cancels, func(cancel string) bool {
		m, _, _ := types.LookupFieldOrMethod(tx.Type(), true, nil, cancel)
		_, ok := m.(*types.Func)
		return ok
	})
}

// isUsed reports whether the code uses the result of a call.
func isUsed(call *ssa.Call) bool {
	return slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
		_, debug := ref.(*ssa.DebugRef)
		return !debug
	})
}

// onlyReadsData reports whether the function uses a transaction before the commit, and only to read data. The
// commit then has nothing to store.
func onlyReadsData(commit ssa.CallInstruction, tx ssa.Value) bool {
	reads, changes := false, false
	_, atEnd := commit.(*ssa.Defer)
	eachUse(commit.Parent(), tx, func(instr ssa.CallInstruction) {
		call := instr.Common()
		name, on := inspect.MethodCall(call)
		switch {
		case !atEnd && instr.Parent() == commit.Parent() && !engine.MayPrecede(instr, commit, nil): // the commit itself, or a later call
		case on == nil || !inspect.SameOrigin(engine.Origin(on), engine.Origin(tx)):
			changes = true // a different function gets the transaction
		case commitMethods[name] != nil || slices.ContainsFunc([]string{"Rollback", "Discard", "Abort"}, func(s string) bool { return strings.HasPrefix(name, s) }):
		case readsOnly(name, call):
			reads = true
		default:
			changes = true
		}
	})
	return reads && !changes
}

// readsOnly reports whether a method of a transaction only reads data.
func readsOnly(name string, call *ssa.CallCommon) bool {
	if strings.HasPrefix(name, "Query") || strings.HasPrefix(name, "Prepare") {
		return slices.ContainsFunc(call.Args, func(arg ssa.Value) bool {
			text, ok := inspect.StringConst(arg)
			return ok && inspect.IsReadSQL(text)
		})
	}
	return strings.HasPrefix(name, "Get") || strings.HasPrefix(name, "Select") || strings.HasPrefix(name, "View")
}

// eachUse calls visit for each call of fn, or of a function literal in the same declaration,
// that gets the value v.
func eachUse(fn *ssa.Function, v ssa.Value, visit func(ssa.CallInstruction)) {
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	of := engine.Origin(v)
	var walk func(*ssa.Function)
	walk = func(fn *ssa.Function) {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(ssa.CallInstruction)
				if ok && (call.Common().IsInvoke() && inspect.SameOrigin(engine.Origin(call.Common().Value), of) ||
					slices.ContainsFunc(call.Common().Args, func(arg ssa.Value) bool { return inspect.SameOrigin(engine.Origin(arg), of) })) {
					visit(call)
				}
			}
		}
		for _, lit := range fn.AnonFuncs {
			walk(lit)
		}
	}
	walk(fn)
}

// hasReadOnlyOption reports whether fn asks for a transaction that cannot change data, as with
// &sql.TxOptions{ReadOnly: true}.
func hasReadOnlyOption(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return false
		}
		field, ok := store.Addr.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		value, isConst := store.Val.(*ssa.Const)
		v, ok := engine.FieldVar(field)
		return ok && v.Name() == "ReadOnly" && isConst && value.Value != nil && value.Value.Kind() == constant.Bool && constant.BoolVal(value.Value)
	})
}

// readsGormError reports whether fn reads the field Error of a gorm transaction after the
// commit. The method Commit also stores its error there.
func readsGormError(fn *ssa.Function, commit ssa.Instruction, tx ssa.Value) bool {
	if !inspect.TypeIs(tx.Type(), gormDB) {
		return false
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		field, ok := instr.(*ssa.FieldAddr)
		if !ok || !engine.MayPrecede(commit, field, nil) || !inspect.SameOrigin(engine.Origin(field.X), engine.Origin(tx)) {
			return false
		}
		v, ok := engine.FieldVar(field)
		return ok && v.Name() == "Error"
	})
}

func reportCommit(c *inspect.Checker, fn *ssa.Function, commit ssa.CallInstruction) {
	callee := engine.CalleeOf(commit.Common())
	name := callee.Name()
	f := c.Emit(fn, report.RuleCommitError, commit.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the code ignores the error of the commit",
		"if "+name+" fails, the database does not keep the changes, and no code knows it; examine the error of "+name,
		[]report.Evidence{{Pos: commit.Pos(), Label: "the code ignores the error of this call", Kind: report.StepConflict}})
	if inspect.InKnownModule(c.Pass, callee.Pkg()) {
		f.Guess(name) // a transaction of the module, for example in memory
	}
}
