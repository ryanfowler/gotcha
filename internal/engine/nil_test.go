package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

// TestNeverNilCaptured examines a variable that a function literal reads. Each store has a value that is not nil.
func TestNeverNilCaptured(t *testing.T) {
	t.Parallel()
	res := buildSSA(t, `package p

func use(p *int) {}

func always() {
	p := new(int)
	defer func() { println(p) }()
	use(p)
}

func inBranch(cond bool) {
	var p *int
	defer func() { println(p) }()
	if cond {
		p = new(int)
	}
	use(p)
}

func inEachBranch(cond bool) {
	var p *int
	defer func() { println(p) }()
	if cond {
		p = new(int)
	} else {
		p = new(int)
	}
	use(p)
}

func insideBranch(cond bool) {
	var p *int
	defer func() { println(p) }()
	if cond {
		p = new(int)
		use(p)
	}
}

func after() {
	var p *int
	defer func() { println(p) }()
	use(p)
	p = new(int)
}

func inLoop(n int) {
	var p *int
	defer func() { println(p) }()
	for range n {
		p = new(int)
	}
	use(p)
}

func earlierRound(n int) {
	for range n {
		var p *int
		defer func() { println(p) }()
		if n > 2 {
			use(p)
		}
		p = new(int)
	}
}
`)
	for name, want := range map[string]bool{
		"always": true, "inEachBranch": true, "insideBranch": true,
		"inBranch": false, "after": false, "inLoop": false, "earlierRound": false,
	} {
		call, ok := findInstr(srcFunc(t, res, name), func(c *ssa.Call) bool {
			callee := c.Call.StaticCallee()
			return callee != nil && callee.Name() == "use"
		})
		if !ok {
			t.Fatalf("no call to use in %s", name)
		}
		if got := NeverNil(call.Call.Args[0], call); got != want {
			t.Errorf("%s: NeverNil = %t, want %t", name, got, want)
		}
	}
}

// TestNeverNilAfterPanic examines the results that a function returns after it recovers from a panic.
func TestNeverNilAfterPanic(t *testing.T) {
	t.Parallel()
	res := buildSSA(t, `package p

func recovers(f func()) (p *int) {
	defer func() { recover(); println(p) }()
	f()
	p = new(int)
	return
}

func panics(f func()) (p *int) {
	defer func() { println(p) }()
	f()
	p = new(int)
	return
}
`)
	for name, want := range map[string]bool{"recovers": false, "panics": true} {
		fn := srcFunc(t, res, name)
		ret := lastInstr(fn.Recover).(*ssa.Return)
		if got := NeverNil(ret.Results[0], ret); got != want {
			t.Errorf("%s: NeverNil = %t, want %t", name, got, want)
		}
	}
}
