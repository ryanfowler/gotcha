package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

const branchSrc = `package p

var g *int
var x int

func takeSameBlock() *int {
	old := g
	g = nil
	return old
}

func takeCrossBlock(cond bool) *int {
	old := g
	if cond {
		g = nil
		return old
	}
	return nil
}

func deferredNamed() (res *int) {
	defer func() {}()
	res = &x
	return
}
`

func TestReturnedValue(t *testing.T) {
	res := buildSSA(t, branchSrc)

	t.Run("takeSameBlock", func(t *testing.T) {
		fn := srcFunc(t, res, "takeSameBlock")
		ret, ok := findInstr(fn, func(*ssa.Return) bool { return true })
		if !ok {
			t.Fatal("no return found")
		}
		got := ReturnedValue(ret, 0)
		if c, ok := got.(*ssa.Const); ok && c.IsNil() {
			t.Fatalf("ReturnedValue = nil const, want load of old g")
		}
		if got != ret.Results[0] {
			t.Errorf("ReturnedValue = %v, want %v", got, ret.Results[0])
		}
	})

	t.Run("takeCrossBlock", func(t *testing.T) {
		fn := srcFunc(t, res, "takeCrossBlock")
		var checked bool
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				ret, ok := instr.(*ssa.Return)
				if !ok {
					continue
				}
				if _, isLoad := ret.Results[0].(*ssa.UnOp); !isLoad {
					continue
				}
				checked = true
				got := ReturnedValue(ret, 0)
				if c, ok := got.(*ssa.Const); ok && c.IsNil() {
					t.Fatalf("ReturnedValue = nil const, want load of old g")
				}
				if got != ret.Results[0] {
					t.Errorf("ReturnedValue = %v, want %v", got, ret.Results[0])
				}
			}
		}
		if !checked {
			t.Fatal("no return of loaded value found in takeCrossBlock")
		}
	})

	t.Run("deferredNamed", func(t *testing.T) {
		fn := srcFunc(t, res, "deferredNamed")
		ret, ok := findInstr(fn, func(*ssa.Return) bool { return true })
		if !ok {
			t.Fatal("no return found")
		}
		got := ReturnedValue(ret, 0)
		g, ok := got.(*ssa.Global)
		if !ok || g.Name() != "x" {
			t.Errorf("ReturnedValue = %v (%T), want global &x", got, got)
		}
	})
}
