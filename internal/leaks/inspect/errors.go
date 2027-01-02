package inspect

import (
	"go/constant"
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// IsNewError reports whether v is the result of a call that always gives an error.
func IsNewError(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && engine.FuncIs(engine.CalleeOf(&call.Call), "errors.New", "fmt.Errorf")
}

// IsOtherError reports whether f shows an error that is not nil.
func (f Fact) IsOtherError() bool {
	return f.IsNilCheck() && !f.Holds && IsError(f.X.Type())
}

// IsFailure reports whether f shows a type assertion that fails, or a status that is not a
// success. One given status, such as 404, is no sign, because code often returns nil for it.
func (f Fact) IsFailure() bool {
	if extract, ok := f.X.(*ssa.Extract); ok && f.Y == nil && !f.Holds {
		_, assertion := extract.Tuple.(*ssa.TypeAssert)
		return assertion
	}
	test, ok := f.statusTest()
	if !ok || fromCheckingClient(test.resp) {
		return false
	}
	constantIsX := false
	number, ok := f.Y.(*ssa.Const)
	if !ok {
		number, constantIsX = f.X.(*ssa.Const), true
	}
	limit, _ := constant.Int64Val(number.Value)
	if f.op == token.EQL {
		return !f.Holds && (limit/100 == 2 || limit == 2 && test.divisor == "100:int")
	}
	holdsFor := func(status int64) bool {
		if constantIsX {
			return (limit < status) == f.Holds
		}
		return (status < limit) == f.Holds
	}
	return test.divisor == "" && !holdsFor(200) && (holdsFor(100) || holdsFor(599))
}

// fromCheckingClient reports whether resp is the response in a type of another package that embeds
// *http.Response, such as github.Response. The client that gives such a type already returns an
// error for a status that is not a success.
func fromCheckingClient(resp ssa.Value) bool {
	load, ok := resp.(*ssa.UnOp)
	if !ok {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok || !IsEmbedded(addr) {
		return false
	}
	field, _ := engine.FieldVar(addr)
	pkg := addr.Parent().Pkg
	return pkg == nil || field.Pkg() != pkg.Pkg
}

// NilSince returns the check that shows that the error err is nil in block b, or nil if there
// is no such check.
func NilSince(err ssa.Value, b *ssa.BasicBlock) *ssa.If {
	var defBlock *ssa.BasicBlock
	if _, variable, ok := changingVariable(err); ok {
		defBlock = variable.Block()
	} else if def, ok := err.(ssa.Instruction); ok {
		defBlock = def.Block()
	}
	for from := b.Idom(); from != nil; b, from = from, from.Idom() {
		if defBlock != nil && !defBlock.Dominates(from) {
			return nil
		}
		if len(b.Preds) != 1 {
			continue
		}
		if f, ok := FactAfter(from, b); ok && f.IsNilCheck() && SameError(f.X, err) {
			if !f.Holds {
				return nil // the error is not nil, or the code never runs
			}
			return from.Instrs[len(from.Instrs)-1].(*ssa.If)
		}
	}
	return nil
}

// SameError reports whether two checks examine the same error. A closure that captures the
// variable of the error keeps it in memory. Both checks then load it, and no code can change
// it between them.
func SameError(first, second ssa.Value) bool {
	if first == second {
		return true
	}
	from, variable, ok := changingVariable(first)
	to, same, ok2 := changingVariable(second)
	if !ok || !ok2 || variable != same {
		return false
	}
	return !changedBetween(from, to, engine.ChangesOf(variable))
}

// changedBetween reports whether an instruction that changes returns true for can run after
// from and before to, which is not such an instruction. It goes back from to, because the last change is usually near: a search
// from the start of a generated function with thousands of checks takes minutes.
func changedBetween(from, to ssa.Instruction, changes func(ssa.Instruction) bool) bool {
	changed := func(instrs []ssa.Instruction) bool {
		for _, instr := range slices.Backward(instrs) {
			if changes(instr) && engine.MayPrecede(from, instr, nil) {
				return true
			}
		}
		return false
	}
	block := to.Block()
	if changed(block.Instrs[:slices.Index(block.Instrs, to)]) {
		return true
	}
	seen := make([]bool, len(block.Parent().Blocks))
	for work := slices.Clone(block.Preds); len(work) > 0; {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b.Index] {
			continue
		}
		seen[b.Index] = true
		if changed(b.Instrs) {
			return true
		}
		work = append(work, b.Preds...)
	}
	return false
}

// ComparesErrors matches the functions that look for an error in the chain of a different error.
var ComparesErrors = engine.NewFuncSet(map[string]string{
	"errors golang.org/x/xerrors golang.org/x/exp/errors github.com/pkg/errors github.com/cockroachdb/errors " +
		"github.com/pingcap/errors github.com/go-errors/errors github.com/go-faster/errors": "Is",
})
