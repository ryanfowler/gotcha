package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

const flowSrc = `package p

import "testing"

func mark(int) {}

func loops(n int) {
	mark(0)
	for i := range n {
		mark(1)
		for range i {
			mark(2)
		}
		if i == 5 {
			mark(3)
			return
		}
	}
	mark(4)
}

func jumps(c bool) {
	if c {
		goto second
	}
first:
	mark(5)
second:
	mark(6)
	if n > 0 {
		goto first
	}
	mark(7)
}

func self() {
again:
	mark(8)
	goto again
}

var n int

func fail(t testing.TB, c bool) {
	if c {
		t.Error()
		mark(10)
		t.Fatal()
		mark(11)
	}
	mark(12)
}

func stop() { panic("stop") }

func callsStop() { stop() }
`

// marks returns the calls of mark in the program by their argument.
func marks(p *Program) map[int64]*ssa.Call {
	calls := make(map[int64]*ssa.Call)
	for _, fn := range p.Funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok && SSAFuncIs(call.Call.StaticCallee(), "example.com/p.mark") {
					calls[call.Call.Args[0].(*ssa.Const).Int64()] = call
				}
			}
		}
	}
	return calls
}

func TestInLoop(t *testing.T) {
	p := buildProgram(t, flowSrc)
	calls := marks(p)
	for id, want := range map[int64]bool{0: false, 1: true, 2: true, 3: false, 4: false, 5: true, 6: true, 7: false, 8: true} {
		for range 2 { // the second result comes from the cache
			if got := p.InLoop(calls[id]); got != want {
				t.Errorf("InLoop(mark(%d)) = %v, want %v", id, got, want)
			}
		}
	}
}

func TestAfterNoReturn(t *testing.T) {
	p := buildProgram(t, flowSrc)
	calls := marks(p)
	for id, want := range map[int64]bool{0: false, 10: false, 11: true, 12: false} {
		if got := p.AfterNoReturn(calls[id]); got != want {
			t.Errorf("AfterNoReturn(mark(%d)) = %v, want %v", id, got, want)
		}
	}
	call, ok := findInstr(srcFunc(t, p.SSA, "callsStop"), func(*ssa.Call) bool { return true })
	if !ok || !p.NeverReturns(call) || p.NeverReturns(calls[0]) {
		t.Error("NeverReturns must be true for stop and false for mark")
	}
}

func TestEmptyBlocks(t *testing.T) {
	from, to := new(ssa.BasicBlock), new(ssa.BasicBlock)
	from.Succs, to.Preds = []*ssa.BasicBlock{to, to}, []*ssa.BasicBlock{from}
	if lastInstr(from) != nil || SelectedCase(from, to) != nil || Excluded(to) {
		t.Error("an empty block has no branch")
	}
}
