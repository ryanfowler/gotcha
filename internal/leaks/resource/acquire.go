package resource

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
)

// endlessEdges returns the edges that the program does not take: those that end a loop over a channel that no code
// closes, and those that need the error of a function that never fails.
func endlessEdges(c *inspect.Checker, fn *ssa.Function) []inspect.Edge {
	edges := c.Outcomes().ImpossibleEdges(fn)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			receive, ok := instr.(*ssa.UnOp)
			if ok && receive.Op == token.ARROW && receive.CommaOk && staysOpen(c, receive.X) {
				edges = append(edges, closedEdges(receive)...)
			}
		}
	}
	return edges
}

// staysOpen reports whether no code closes the channel ch: it is the channel of a timer or
// of a ticker, or it is in a field that only this package can use, and the package closes
// no such channel. It returns false for a value that is not a channel.
func staysOpen(c *inspect.Checker, ch ssa.Value) bool {
	switch ch := ch.(type) {
	case *ssa.Call:
		callee := ch.Call.StaticCallee()
		return engine.SSAFuncIs(callee, "time.Tick", "time.After")
	case *ssa.UnOp:
		field, ok := ch.X.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		switch types.TypeString(field.X.Type(), nil) {
		case "*time.Ticker", "*time.Timer":
			return true
		}
		variable, ok := engine.FieldVar(field)
		return ok && !variable.Exported() && variable.Pkg() == c.Pass.Pkg && !closes(c, ch.Type())
	}
	return false
}

// closes reports whether the package closes a channel with the elements of t, or gives
// such a channel to other code that can close it.
func closes(c *inspect.Checker, t types.Type) bool {
	ch, ok := t.Underlying().(*types.Chan)
	if !ok {
		return true
	}
	closed := inspect.Memo(c, func() closedElements { return findClosed(c) })
	return slices.ContainsFunc(closed, func(elem types.Type) bool { return types.Identical(elem, ch.Elem()) })
}

// closedElements holds the types of the elements of the channels that the package can close.
type closedElements []types.Type

func findClosed(c *inspect.Checker) (found closedElements) {
	for _, fn := range c.Prog.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				for _, v := range givenAway(c, instr) {
					if ch, ok := v.Type().Underlying().(*types.Chan); ok && ch.Dir() != types.RecvOnly {
						found = append(found, ch.Elem())
					}
				}
			}
		}
	}
	return found
}

// givenAway returns the values that instr closes, returns, puts in an interface, or gives
// to a function of a different package.
func givenAway(c *inspect.Checker, instr ssa.Instruction) []ssa.Value {
	switch x := instr.(type) {
	case *ssa.Return:
		return x.Results
	case *ssa.MakeInterface:
		return []ssa.Value{x.X}
	case ssa.CallInstruction:
		if builtin, ok := x.Common().Value.(*ssa.Builtin); ok && builtin.Name() != "close" {
			return nil
		}
		if callee := x.Common().StaticCallee(); callee != nil && callee.Pkg == c.Prog.SSA.Pkg {
			return nil
		}
		return x.Common().Args
	}
	return nil
}
