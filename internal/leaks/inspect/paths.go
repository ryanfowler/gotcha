package inspect

import (
	"go/constant"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Fact is what the code knows after it takes one side of a branch. If op is
// token.EQL or token.LSS, the fact is about the comparison "x op y". If not, it
// is about the bool x.
type Fact struct {
	op    token.Token
	X, Y  ssa.Value // y is nil if the fact is about a bool
	Holds bool
}

// FactAfter returns the fact that is true after a step from one block to the
// next. It returns false if the step is not one side of a branch, or if the
// branch compares floating-point numbers, which can be unordered.
func FactAfter(from, to *ssa.BasicBlock) (Fact, bool) {
	if len(from.Instrs) == 0 || len(from.Succs) != 2 || from.Succs[0] == from.Succs[1] {
		return Fact{}, false
	}
	branch, ok := from.Instrs[len(from.Instrs)-1].(*ssa.If)
	if !ok {
		return Fact{}, false
	}
	return FactOf(branch.Cond, to == from.Succs[0])
}

// FactOf returns the fact that the bool cond has the value holds.
func FactOf(cond ssa.Value, holds bool) (Fact, bool) {
	cond, holds = engine.PeelNot(cond, holds)
	if cmp, ok := cond.(*ssa.BinOp); ok && !isFloat(cmp.X.Type()) && !isFloat(cmp.Y.Type()) {
		if (engine.IsNilConst(cmp.X) || engine.IsConstString(cmp.X, true)) && (cmp.Op == token.EQL || cmp.Op == token.NEQ) {
			return Fact{token.EQL, cmp.Y, cmp.X, holds == (cmp.Op == token.EQL)}, true
		}
		switch cmp.Op {
		case token.EQL:
			return Fact{token.EQL, cmp.X, cmp.Y, holds}, true
		case token.NEQ:
			return Fact{token.EQL, cmp.X, cmp.Y, !holds}, true
		case token.LSS:
			return Fact{token.LSS, cmp.X, cmp.Y, holds}, true
		case token.GEQ:
			return Fact{token.LSS, cmp.X, cmp.Y, !holds}, true
		case token.GTR:
			return Fact{token.LSS, cmp.Y, cmp.X, holds}, true
		case token.LEQ:
			return Fact{token.LSS, cmp.Y, cmp.X, !holds}, true
		}
	}
	return Fact{X: cond, Holds: holds}, true
}

// Mirrored returns the comparison operator with its operands swapped.
func Mirrored(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GTR
	case token.LEQ:
		return token.GEQ
	case token.GTR:
		return token.LSS
	case token.GEQ:
		return token.LEQ
	}
	return op
}

// Negated returns the logical negation of a comparison operator.
func Negated(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GEQ
	case token.LEQ:
		return token.GTR
	case token.GTR:
		return token.LEQ
	case token.GEQ:
		return token.LSS
	case token.EQL:
		return token.NEQ
	case token.NEQ:
		return token.EQL
	}
	return op
}

func isFloat(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsFloat != 0
}

// IsNilCheck reports whether f is about the comparison "x == nil".
func (f Fact) IsNilCheck() bool {
	return f.op == token.EQL && engine.IsNilConst(f.Y)
}

// sameValue reports whether a and b are always equal: the same value, equal
// constants, two loads of a variable that does not change, or two calls that
// examine the same arguments.
func sameValue(a, b ssa.Value) bool {
	if a == b {
		return true
	}
	switch a := a.(type) {
	case *ssa.Const:
		b, ok := b.(*ssa.Const)
		if !ok || !types.Identical(a.Type(), b.Type()) {
			return false
		}
		if a.Value == nil || b.Value == nil {
			return a.Value == nil && b.Value == nil
		}
		return constant.Compare(a.Value, token.EQL, b.Value)
	case *ssa.UnOp:
		if sentinel := engine.SentinelError(a); sentinel != nil {
			return sentinel == engine.SentinelError(b)
		}
		x, xFields, ok := engine.UnchangedVariable(a)
		y, yFields, ok2 := engine.UnchangedVariable(b)
		return ok && ok2 && x == y && slices.Equal(xFields, yFields)
	case *ssa.Call:
		b, ok := b.(*ssa.Call)
		if !ok || !engine.ExaminesArguments(a) || a.Call.StaticCallee() != b.Call.StaticCallee() {
			return false
		}
		for i, arg := range a.Call.Args {
			if _, nested := arg.(*ssa.Call); arg != b.Call.Args[i] && (nested || !sameValue(arg, b.Call.Args[i])) {
				return false
			}
		}
		return true
	}
	return false
}

// statusTest is a comparison of the status of an HTTP response with a constant. Code
// that gets a response does not change its status, so two equal tests have one result.
type statusTest struct {
	resp    ssa.Value
	op      token.Token
	number  string
	divisor string // such as "100" for resp.StatusCode/100 == 2, or ""
	right   bool   // the status is the right operand of an operator with an order
}

// statusTest returns the comparison of f, if it examines the status of a response.
func (f Fact) statusTest() (statusTest, bool) {
	if f.Y == nil {
		return statusTest{}, false
	}
	t := statusTest{op: f.op}
	status, number := f.X, f.Y
	if _, ok := status.(*ssa.Const); ok {
		status, number = number, status
		t.right = f.op != token.EQL
	}
	if quotient, ok := status.(*ssa.BinOp); ok && quotient.Op == token.QUO {
		divisor, ok := quotient.Y.(*ssa.Const)
		if !ok {
			return statusTest{}, false
		}
		status, t.divisor = quotient.X, divisor.Name()
	}
	load, ok := status.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return statusTest{}, false
	}
	field, ok := load.X.(*ssa.FieldAddr)
	if !ok || !engine.TypeIs(field.X.Type(), "*net/http.Response") {
		return statusTest{}, false
	}
	variable, ok := engine.FieldVar(field)
	constant, isConst := number.(*ssa.Const)
	if !ok || !isConst || variable.Name() != "StatusCode" {
		return statusTest{}, false
	}
	t.resp, t.number = field.X, constant.Name()
	return t, true
}

// changingVariable returns the local variable that v is loaded from, if it can get
// more than one value. A closure that captures a variable keeps it in memory:
//
//	defer func() { log(err) }()
//	f, err := os.Open(name) // stores to err
//	if err != nil { ... }   // loads err
func changingVariable(v ssa.Value) (*ssa.UnOp, *ssa.Alloc, bool) {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil, nil, false
	}
	variable, ok := load.X.(*ssa.Alloc)
	if !ok {
		return nil, nil, false
	}
	_, _, unchanged := engine.UnchangedVariable(v)
	return load, variable, !unchanged
}

// loopsThatStart returns the headers of the loops that execute instr in each
// iteration and that do not contain outside. A loop that starts goroutines, one
// for each worker, is written to have an iteration.
func loopsThatStart(instr, outside ssa.Instruction) []*ssa.BasicBlock {
	var headers []*ssa.BasicBlock
	for h := instr.Block(); h != nil; h = h.Idom() {
		if h.Dominates(outside.Block()) {
			break
		}
		for _, p := range h.Preds {
			if instr.Block().Dominates(p) {
				headers = append(headers, h)
				break
			}
		}
	}
	return headers
}
