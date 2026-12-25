package inspect

import (
	"slices"
	"testing"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// TestDecidedStep examines loops: DecidedStep knows if a loop always has an iteration.
func TestDecidedStep(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
func literal() { for range []string{"a", "b"} { println() } }
func made() { for range make([]int, 3) { println() } }
func counted() { for i := 0; i < 3; i++ { println() } }
func filled() { for range map[int]string{1: "a"} { println() } }
func variable() { names := []string{"a"}; f := func() { println(len(names)) }; for range names { f() } }

func none() { for range []string{} { println() } }
func zero() { for range make([]int, 0) { println() } }
func unknown(n int) { for range make([]int, n) { println() } }
func parameter(names []string) { for range names { println() } }
func emptied() { m := map[int]string{1: "a"}; delete(m, 1); for range m { println() } }
func part(names []string) { for range names[1:] { println() } }
`)
	for name, want := range map[string]string{
		"literal": "body", "made": "body", "counted": "body", "filled": "body", "variable": "body",
		"none": "end", "zero": "end",
		"unknown": "", "parameter": "", "emptied": "", "part": "",
	} {
		fn := c.function(t, name)
		// The header of the loop has the only branch.
		header := instrs[*ssa.If](fn)[0].Block()
		next := DecidedStep(fn.Blocks[0], header)
		got := ""
		if next != nil {
			got = "end"
			if c.Prog.InLoop(next.Instrs[0]) {
				got = "body"
			}
		}
		if got != want {
			t.Errorf("%s: the first step goes to %q, want %q", name, got, want)
		}
	}
}

// TestIsDefinitelyNonNil also shows why engine.NeverNil cannot replace the function.
func TestIsDefinitelyNonNil(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
type fault struct{}
func (*fault) Error() string { return "" }
func get() *fault

func object() any { return &fault{} }
func boxed() error { return get() }
func plain() *fault { return get() }
func literalNil() error { return nil }
`)
	for name, want := range map[string]struct{ notNil, neverNil bool }{
		"object":     {true, true},
		"boxed":      {true, false}, // the interface is not nil, but its pointer can be
		"plain":      {false, false},
		"literalNil": {false, false},
	} {
		ret := instrs[*ssa.Return](c.function(t, name))[0]
		if got := IsDefinitelyNonNil(ret.Results[0]); got != want.notNil {
			t.Errorf("IsDefinitelyNonNil in %s = %t, want %t", name, got, want.notNil)
		}
		if got := engine.NeverNil(ret.Results[0], ret); got != want.neverNil {
			t.Errorf("engine.NeverNil in %s = %t, want %t", name, got, want.neverNil)
		}
	}
}

// TestNoReturnEndsBlock checks the property on which the rules depend: the SSA form has no path that continues after
// a call that never returns. Thus, a search for a path needs no test for such a call.
func TestNoReturnEndsBlock(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
import ("log"; "os"; "runtime"; "syscall")

func exit() { os.Exit(1); println() }
func sysExit() { syscall.Exit(1); println() }
func fatal() { log.Fatal("a"); println() }
func fatalf(l *log.Logger) { l.Fatalf("a"); println() }
func panicln() { log.Panicln("a"); println() }
func goexit() { runtime.Goexit(); println() }
func own() { exit(); println() }
`)
	for _, name := range []string{"exit", "sysExit", "fatal", "fatalf", "panicln", "goexit", "own"} {
		fn := c.function(t, name)
		for _, b := range fn.Blocks {
			if _, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Panic); !ok {
				t.Errorf("%s: a block ends with %v, want a panic", name, b.Instrs[len(b.Instrs)-1])
			}
		}
	}
}

func TestStoppingErrors(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
import ("fmt"; "log"; "os")

func check(err error) { if err != nil { log.Fatal(err) } }
func second(name string, err error) { if err == nil { return }; fmt.Println(name); os.Exit(1) }
func panics(err error) { if err != nil { panic(err) } }

func logs(err error) { if err != nil { log.Println(err) } }
func sometimes(err error, ok bool) { if err != nil { if ok { return }; log.Fatal(err) } }
func ignores(err error) { log.Fatal("a") }
`)
	for name, want := range map[string][]int{
		"check": {0}, "second": {1}, "panics": {0}, "logs": nil, "sometimes": nil,
		"ignores": nil, // it does not examine the error
	} {
		if got := StoppingErrors(c.function(t, name)); !slices.Equal(got, want) {
			t.Errorf("StoppingErrors(%s) = %v, want %v", name, got, want)
		}
	}
}

// TestRepeats compares Repeats with engine.Program.InLoop.
func TestRepeats(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
func loops(n int) {
	println("before")
	for i := range n {
		if i == 2 {
			println("last")
			break
		}
		for { if n > 1 { break } }
	}
again:
	println("after")
	if n > 3 { goto again }
}
`)
	repeats := 0
	for _, instr := range instrs[ssa.Instruction](c.function(t, "loops")) {
		got, want := Repeats(instr), c.Prog.InLoop(instr)
		if got != want {
			t.Errorf("Repeats(%v) = %t, but InLoop gives %t", instr, got, want)
		}
		if got {
			repeats++
		}
	}
	if repeats == 0 {
		t.Error("no instruction repeats")
	}
}

// TestSoleUses shows how the functions that examine the uses of a function literal differ.
func TestSoleUses(t *testing.T) {
	t.Parallel()
	c := newTestChecker(t, `
func run(f func())

func deferred(n int) { defer func() { println(n) }() }
func twice(n int) { f := func() { println(n) }; defer f(); defer f() }
func argument(n int) { defer run(func() { println(n) }) }
func called(n int) { func() { println(n) }() }
func given(n int) { run(func() { println(n) }) }
`)
	for name, want := range map[string]struct{ soleDefer, onlyDeferred, soleCall bool }{
		"deferred": {true, true, true},
		"twice":    {false, true, false},
		"argument": {false, true, false},
		"called":   {false, false, true},
		"given":    {false, false, false},
	} {
		closure := instrs[*ssa.MakeClosure](c.function(t, name))[0]
		if got := SoleDeferOfClosure(closure) != nil; got != want.soleDefer {
			t.Errorf("%s: SoleDeferOfClosure finds a defer statement: %t, want %t", name, got, want.soleDefer)
		}
		if got := OnlyDeferred(closure); got != want.onlyDeferred {
			t.Errorf("%s: OnlyDeferred = %t, want %t", name, got, want.onlyDeferred)
		}
		if got := SoleCall(closure.Fn.(*ssa.Function)) != nil; got != want.soleCall {
			t.Errorf("%s: SoleCall finds a call: %t, want %t", name, got, want.soleCall)
		}
	}
}
