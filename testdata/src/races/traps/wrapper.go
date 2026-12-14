package traps

import (
	"fmt"
	"runtime"
)

// A goroutine calls a function that makes an access only in some state.
// The function that starts the goroutine cannot tell that the access
// runs, or it knows that the access does not run.

type gate struct {
	closed bool
	n      int
}

func (g *gate) pass() {
	if !g.closed {
		g.n++
	}
}

func (g *gate) passIf(ok bool) {
	if ok {
		g.n++
	}
}

// A caller made the object and can have closed the gate.
func wrapperOnParameter(g *gate) int {
	go func() { g.pass() }()
	return g.n
}

// The function closes the gate first.
func wrapperAfterClose() int {
	g := &gate{}
	g.closed = true
	go func() { g.pass() }()
	return g.n
}

func wrapperAfterCloseInLiteral() int {
	g := &gate{closed: true}
	go func() { g.pass() }()
	return g.n
}

func (g *gate) shut(yes bool) {
	if yes {
		g.closed = true
	}
}

func wrapperAfterCloseInCallee() int {
	g := &gate{}
	g.shut(true)
	go func() { g.pass() }()
	return g.n
}

// The wrapper chooses the argument that decides the access.
func wrapperChoosesArgument() int {
	g := &gate{}
	go func() { g.passIf(false) }()
	return g.n
}

// The wrapper sets the state before the call.
func wrapperSetsState() int {
	g := &gate{}
	go func() {
		g.closed = true
		g.pass()
	}()
	return g.n
}

// The wrapper runs other code before the call.
func wrapperRunsCode(prepare func(*gate)) int {
	g := &gate{}
	go func() {
		prepare(g)
		g.pass()
	}()
	return g.n
}

// A constructor made the object and can have closed the gate.
func newClosedGate() *gate { return &gate{closed: true} }

func wrapperOnConstructed() int {
	g := newClosedGate()
	go func() { g.pass() }()
	return g.n
}

// The object is new, so the condition is false, and nothing sets it.
type startGate struct {
	ready bool
	limit int
	n     int
}

func (g *startGate) run() {
	if g.ready {
		g.n++
	}
}

func (g *startGate) runBelowLimit() {
	if g.n < g.limit {
		g.n++
	}
}

func wrapperOnZeroState() int {
	g := &startGate{}
	go func() { g.run() }()
	return g.n
}

func wrapperOnZeroLimit() int {
	g := &startGate{}
	go func() { g.runBelowLimit() }()
	return g.n
}

// A method of an argument runs inside a pure function and ends the goroutine.
type stopper int

func (stopper) String() string {
	runtime.Goexit()
	return ""
}

func wrapperFormatsFirst() int {
	g := &gate{}
	go func() {
		_ = fmt.Sprintf("%s", stopper(0))
		g.pass()
	}()
	return g.n
}
