package errcheck

import (
	"fmt"
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// A type assertion that fails gives nil for a pointer or an interface, and so does a map without the key. The code that handles
// this case must not use the value:
//
//	table, ok := obj.(*Table)
//	if !ok {
//		log.Printf("no table: %s", table.Name) // panics
//		return
//	}
//
// The branch is often only a check for safety, because each caller gives a value with the correct type. The code then does not panic. So these
// findings are unsupported.

// CheckUsesAfterNotOK reports the uses of a nil value after a failed type assertion, or after a map lookup without a result.
func CheckUsesAfterNotOK(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if l, ok := lookupOf(instr); ok {
					checkUseAfterNotOK(c, fn, l)
				}
			}
		}
	}
}

// lookup is an instruction that gives a value and a result ok. The value is nil if ok is false.
type lookup struct {
	instr     ssa.Instruction
	value, ok *ssa.Extract
	source    string // what gives the value
	failure   string // why it gives nil
	assumes   string
}

// lookupOf returns the lookup that instr makes. ok is false if instr is a different instruction, if its value is never nil, or if the code
// does not use both results.
func lookupOf(instr ssa.Instruction) (l lookup, ok bool) {
	switch x := instr.(type) {
	case *ssa.TypeAssert:
		if !x.CommaOk {
			return l, false
		}
		l = lookup{instr: x, source: "type assertion", failure: "the value has a different type", assumes: "The value can have a different type."}
	case *ssa.Lookup:
		if !x.CommaOk {
			return l, false
		}
		l = lookup{instr: x, source: "map lookup", failure: "the map does not have the key", assumes: "The key can be missing in the map."}
	default:
		return l, false
	}
	for _, ref := range *instr.(ssa.Value).Referrers() {
		if result, isExtract := ref.(*ssa.Extract); isExtract && result.Index == 0 {
			l.value = result
		} else if isExtract {
			l.ok = result
		}
	}
	return l, l.value != nil && l.ok != nil && isNilAsZero(l.value.Type())
}

// isNilAsZero reports whether the zero value of t is a nil pointer or a nil interface.
func isNilAsZero(t types.Type) bool {
	if _, isParam := types.Unalias(t).(*types.TypeParam); isParam {
		return false
	}
	switch t.Underlying().(type) {
	case *types.Pointer, *types.Interface:
		return true
	}
	return false
}

// checkUseAfterNotOK reports the first use of the value of l that runs only after the failure, or always runs after it.
func checkUseAfterNotOK(c *inspect.Checker, fn *ssa.Function, l lookup) {
	var failed []inspect.Edge
	for _, ok := range inspect.LoadsOf(l.ok) {
		failed = append(failed, inspect.BoolEdges(ok, false)...)
	}
	notNil := inspect.NilCheckEdges(l.value, false)
	stop := func(instr ssa.Instruction) bool {
		call, isCall := instr.(ssa.CallInstruction)
		return instr == l.instr || isCall && mayStop(call.Common()) || givesValue(instr, l.value)
	}
	for _, step := range failed {
		branch := step[0].Instrs[len(step[0].Instrs)-1]
		blocked := func(from, to *ssa.BasicBlock) bool {
			return from == step[0] && to != step[1] || slices.Contains(notNil, inspect.Edge{from, to})
		}
		for _, b := range blocksAfter(step, failed) {
			for _, instr := range b.Instrs {
				use := panicsOnNil(instr, l.value)
				if !use.pos.IsValid() || !use.shown || use.deferred || !engine.Reaches(branch, instr, stop, blocked) {
					continue
				}
				reportNotOK(c, fn, l, use.pos)
				return
			}
		}
	}
}

// blocksAfter returns the blocks that run only after one of the steps in failed, if step leads to them, and the blocks that always run
// after step.
func blocksAfter(step inspect.Edge, failed []inspect.Edge) []*ssa.BasicBlock {
	start := step[1]
	var blocks []*ssa.BasicBlock
	if !slices.ContainsFunc(start.Preds, func(pred *ssa.BasicBlock) bool { return !slices.Contains(failed, inspect.Edge{pred, start}) }) {
		for _, b := range start.Parent().DomPreorder() {
			if start.Dominates(b) && !inspect.UnreachableBlock(b) {
				blocks = append(blocks, b)
			}
		}
	}
	var line []*ssa.BasicBlock // without a branch
	for b := start; !slices.Contains(line, b) && !inspect.UnreachableBlock(b); b = b.Succs[0] {
		line = append(line, b)
		if len(b.Succs) != 1 {
			break
		}
	}
	return append(blocks, line...)
}

func reportNotOK(c *inspect.Checker, fn *ssa.Function, l lookup, use token.Pos) {
	f := c.Emit(fn, report.RuleUseAfterError, use, engine.Frame(fn).RelString(c.Pass.Pkg),
		"the value is used although the "+l.source+" failed",
		fmt.Sprintf("the value from the %s at %s is nil if %s, and this code then panics; do not use the value if the check fails", l.source, c.At(l.instr.Pos()), l.failure),
		[]report.Evidence{
			{Pos: l.instr.Pos(), Label: "the " + l.source + " gives the value here"},
			{Pos: use, Label: "the code uses the value here", Kind: report.StepConflict},
		})
	if f != nil {
		f.Trigger = "The " + l.source + " fails, because " + l.failure + "."
		f.Confirm() // the language specification tells that the value is nil
		f.LacksSupport(l.assumes)
	}
}
