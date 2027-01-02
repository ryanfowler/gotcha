package engine

import (
	"go/types"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
)

// stops reports whether f panics.
func stops(f func()) (stopped bool) {
	defer func() { stopped = recover() != nil }()
	f()
	return false
}

func TestLimitWork(t *testing.T) {
	pkg, other := types.NewPackage("p", "p"), types.NewPackage("other", "other")
	fn, otherFn := &ssa.Function{Prog: new(ssa.Program)}, &ssa.Function{Prog: new(ssa.Program)}
	end, endOther := LimitWork(pkg, 100), LimitWork(other, 1_000_000)
	startMeter(fn.Prog, pkg)
	startMeter(otherFn.Prog, other)

	if stops(func() { Work(fn, 60); Work(fn, 40); Work(nil, 1000) }) {
		t.Error("the analysis stopped below the limit")
	}
	if !stops(func() { Work(fn, 1) }) || !stops(func() { Work(fn, 0) }) {
		t.Error("the analysis did not stop at the limit")
	}
	var recur func(depth int)
	recur = func(depth int) {
		Work(otherFn, 1)
		if depth > 0 {
			recur(depth - 1)
		}
	}
	if stops(func() { recur(maxDepth - depthInterval) }) {
		t.Error("a search of permitted depth stopped")
	}
	if !stops(func() { recur(maxDepth + depthInterval) }) {
		t.Error("a search with too many calls in progress did not stop")
	}
	for name, end := range map[string]func() error{"p": end, "other": endOther} {
		if err := end(); err == nil || !strings.Contains(err.Error(), "too much work") {
			t.Errorf("%s: err = %v, want the limit", name, err)
		}
	}
	end = LimitWork(pkg, 100)
	startMeter(fn.Prog, pkg)
	rounds := 0
	if stops(func() { Repeat([]*ssa.Function{fn, fn}, func(*ssa.Function) bool { rounds++; return rounds < 5 }) }) || rounds != 6 {
		t.Errorf("%d calls of a search that ends, want 6", rounds)
	}
	if !stops(func() { Repeat([]*ssa.Function{fn}, func(*ssa.Function) bool { return true }) }) || end() == nil {
		t.Error("a search in which each round changes a result did not stop")
	}
	if stops(func() { Work(fn, 1000); Work(otherFn, 1000) }) {
		t.Error("the limit is there after its end")
	}
	if err := LimitWork(pkg, 100)(); err != nil {
		t.Errorf("err = %v for a package without a search", err)
	}
}

// TestLimitWorkForgetsPrograms checks that no program of a package stays in memory after the end of its analysis. A package can have two: the
// first one shows which calls end the run.
func TestLimitWorkForgetsPrograms(t *testing.T) {
	pkg := types.NewPackage("p", "p")
	first, second := &ssa.Function{Prog: new(ssa.Program)}, &ssa.Function{Prog: new(ssa.Program)}
	end := LimitWork(pkg, 100)
	startMeter(first.Prog, pkg)
	startMeter(second.Prog, pkg)
	if meterOf(second) == nil {
		t.Error("the second program has no limit")
	}
	if err := end(); err != nil {
		t.Error(err)
	}
	for name, fn := range map[string]*ssa.Function{"first": first, "second": second} {
		if _, known := meters.Load(fn.Prog); known || meterOf(fn) != nil {
			t.Errorf("the %s program is still there", name)
		}
	}
}
