package engine

import (
	"go/ast"
	"testing"

	"golang.org/x/tools/go/ssa"
)

// unreached is the argument of each mark that no run gets to.
const unreached = 99

// TestEndings tests that the SSA form has no code after a call that ends the run, and that it has all other code.
func TestEndings(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		marks      int // the other marks are 0, 1, and so on
	}{
		{"the name decides", `
type Logger interface {
	Fatal(...any)
	Warn(...any)
	Fatalf(string, ...any) error
}

type server struct{ log Logger }

func (s *server) die() {
	s.log.Fatal()
	mark(99)
}

func branches(s *server, l Logger, n int) {
	if n == 1 {
		l.Fatal()
		mark(99)
	}
	if n == 2 {
		s.die()
		mark(99)
	}
	if n == 3 {
		l.Warn()
		_ = l.Fatalf("")
		mark(0)
	}
	mark(1)
}

func lists(l Logger, ch chan int, n int) {
	switch n {
	case 1:
		mark(2)
	default:
		(l.Fatal())
		mark(99)
	}
	select {
	case <-ch:
		l.Fatal()
		mark(99)
	default:
		mark(3)
	}
again:
	l.Fatal()
	mark(99)
	goto again
}

func later(l Logger) {
	defer l.Fatal()
	go l.Fatal()
	mark(4)
}

var literal = func(l Logger) {
	mark(5)
	l.Fatal()
	mark(99)
}

func generic[T Logger](l T) {
	mark(6)
	Logger(l).Fatal()
	mark(99)
}
`, 7},
		{"exit of a process or of a state", `
type state interface {
	Enter()
	Exit()
}

type view interface{ Exit(next state) }

type process interface{ Exit(code int) }

type logger interface{ Exit(...any) }

type dialog struct {
	Exit     func()
	ExitFunc func(code int)
}

func change(from, to state, v view, d *dialog) {
	from.Exit()
	to.Enter()
	mark(0)
	v.Exit(to)
	mark(1)
	d.Exit()
	mark(2)
}

func end(p process, l logger, d *dialog, n int) {
	switch n {
	case 1:
		p.Exit(1)
		mark(99)
	case 2:
		l.Exit("x")
		mark(99)
	case 3:
		d.ExitFunc(1)
		mark(99)
	}
}
`, 3},
		{"testing", `
type check struct{ testing.TB }

func test(t testing.TB, c check, n int) {
	switch n {
	case 1:
		t.SkipNow()
		mark(99)
	case 2:
		c.Fatalf("")
		mark(99)
	case 3:
		t.Error()
		mark(0)
	}
}

func value(t testing.TB) {
	fail := t.Fatal
	mark(1)
	fail()
	mark(99)
}
`, 2},
		{"values", `
var exit = stop

type server struct {
	ExitFunc func(int)
	Stop     func(int)
}

func variable() {
	exit()
	mark(99)
}

func callsVariable() {
	variable()
	mark(99)
}

func field(s *server, n int) {
	s.Stop(1)
	mark(0)
	s.ExitFunc(1)
	mark(99)
}

type file struct{}

func (file) Print(...any) {}
func (file) Fatal(...any) { stop() }

func method(l file, n int) {
	stop := l.Fatal
	if n == 1 {
		stop = l.Print
	}
	stop()
	mark(1)
	end := l.Fatal
	end()
	mark(99)
}

func literal() {
	func() { stop() }()
	mark(99)
}

func recovers() {
	defer func() { _ = recover() }()
	exit := stop
	exit()
}

func callsRecovers() {
	recovers()
	mark(2)
}
`, 3},
		{"a logger that does nothing", `
type Logger interface{ Fatal(...any) }

type none struct{}

func (none) Fatal(...any) {}

type real struct{}

func (real) Fatal(...any) { stop() }

func known(unknown Logger) {
	var l Logger = none{}
	l.Fatal()
	mark(0)
	l = real{}
	l.Fatal()
	mark(99)
}

func notKnown(l Logger) {
	l.Fatal()
	mark(99)
}
`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := buildProgram(t, `package p

import "testing"

var _ testing.TB

func mark(int) {}

func stop() { panic("stop") }
`+tc.code)
			calls := marks(p)
			for _, fn := range p.Funcs {
				AnyInstr(fn, func(instr ssa.Instruction) bool {
					call, ok := instr.(*ssa.Call)
					if ok && SSAFuncIs(call.Call.StaticCallee(), "example.com/p.mark") && call.Call.Args[0].(*ssa.Const).Int64() == unreached {
						t.Errorf("code after the end of the run in %s", fn)
					}
					return false
				})
				if hasNewStatement(p.SyntaxOf(fn)) {
					t.Errorf("the syntax of %s has a new statement", fn)
				}
			}
			for id := range int64(tc.marks) {
				if calls[id] == nil {
					t.Errorf("no code for mark(%d)", id)
				}
			}
		})
	}
}

// hasNewStatement reports whether syntax has a statement that endAfter adds.
func hasNewStatement(syntax ast.Node) (found bool) {
	if syntax == nil {
		return false
	}
	ast.Inspect(syntax, func(n ast.Node) bool {
		if text, ok := n.(*ast.BasicLit); ok && text.Value == `"noreturn"` {
			found = true
		}
		return true
	})
	return found
}
