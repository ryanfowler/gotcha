package prooftest

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// orderProgram is a program that locks a mutex again if the box is closed.
const orderProgram = `package main

import (
	"os"
	"sync"
	"sync/atomic"
)

type box struct {
	mu     sync.Mutex
	path   string
	closed bool
	done   atomic.Bool
}

func newBox(path string) *box { return &box{path: path} }

func (b *box) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

func (b *box) Close() {
	b.mu.Lock()
	b.closed = true
	b.done.Store(true)
	b.mu.Unlock()
}

func (b *box) Use() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if %s {
		println(b.name())
	}
}

type user interface{ Use() }

type outer struct{ *box }

func call(f func()) { f() }

var first, second = &box{}, &box{}

func getBox(isNew bool) *box {
	if isNew {
		return &box{}
	}
	return first
}

func run(b *box) {
	%s
}

func main() {
	b := newBox(os.Args[0])
	_ = b
	%s
}
`

// TestOrderOfCalls checks that a condition has no proof if the program sets its value only after the condition. Go stops a program with a
// deadlock.
func TestOrderOfCalls(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("the test builds programs")
	}
	cases := []struct {
		name, run, main string
		deadlock        bool
	}{
		{name: "closelast", main: "b.Use(); b.Close()"},
		{name: "closefirst", main: "b.Close(); b.Use()", deadlock: true},
		{name: "deferredclose", main: "defer b.Close(); b.Use()"},
		{name: "deferreduse", main: "defer b.Use(); b.Close()", deadlock: true},
		{name: "deferredboth", main: "defer b.Use(); defer b.Close()", deadlock: true},
		{name: "useagain", main: "b.Use(); b.Close(); b.Use()", deadlock: true},
		{name: "loop", main: "for range 2 { b.Use(); b.Close() }", deadlock: true},
		{name: "otherbranch", main: "if len(os.Args) > 1 { b.Close() } else { b.Use() }"},
		{name: "afterbranch", main: "if len(os.Args) > 0 { b.Close() }; b.Use()", deadlock: true},
		{name: "inside", run: "b.Use()", main: "run(b); b.Close()"},
		{name: "insideclose", run: "b.Close()", main: "b.Use(); run(b)"},
		{name: "insidetwice", run: "b.Use(); b.Close()", main: "run(b); run(b)", deadlock: true},
		{name: "recursive", run: "b.Use(); if !b.closed { b.Close(); run(b) }", main: "run(b)", deadlock: true},
		{name: "goroutine", run: "go b.Close(); for !b.done.Load() {}", main: "run(b); b.Use()", deadlock: true},
		{name: "function", run: "f := b.Close; f()", main: "run(b); b.Use(); b.Close()", deadlock: true},
		{name: "methodvalue", main: "use := b.Use; use(); b.Close()"},
		{name: "methodvalueagain", main: "use := b.Use; b.Use(); use(); b.Close()"},
		{name: "methodvaluelast", main: "use := b.Use; b.Close(); use()", deadlock: true},
		{name: "methodexpression", main: "use := (*box).Use; use(b); b.Close()"},
		{name: "methodvaluetwice", main: "use := b.Use; use(); use(); b.Close()"},
		{name: "methodvaluebetween", main: "use := b.Use; use(); b.Close(); use()", deadlock: true},
		{name: "methodpromoted", main: "o := outer{b}; use := o.Use; use(); b.Close()"},
		{name: "methodpromotedlast", main: "o := outer{b}; use := o.Use; o.Close(); use()", deadlock: true},
		{name: "methodargument", main: "call(b.Use); b.Close()"},
		{name: "methodargumentlast", main: "b.Close(); call(b.Use)", deadlock: true},
		{name: "methodcaptured", main: "use := b.Use; again := func() { use() }; again(); again(); b.Close()"},
		{name: "methodcapturedlast", main: "use := b.Use; again := func() { use() }; again(); b.Close(); again()", deadlock: true},
		{name: "methodfield", main: "x := struct{ f func() }{b.Use}; x.f(); b.Close()"},
		{name: "methodchosen", main: "use := b.Use; if len(os.Args) > 5 { use = func() {} }; use(); b.Close()"},
		{name: "methodinterface", main: "var u user = b; u.Use(); b.Close()"},
		{name: "methodinterfacelast", main: "var u user = b; b.Close(); u.Use()", deadlock: true},
		{name: "methodgiven", main: "var once sync.Once; b.Use(); once.Do(b.Close)"},
		{name: "methodgivenfirst", main: "var once sync.Once; once.Do(b.Close); b.Use()", deadlock: true},
		{name: "methodgoroutine", main: "var wg sync.WaitGroup; wg.Go(func() { for !b.done.Load() {}; b.Use() }); b.Close(); wg.Wait()", deadlock: true},
		{name: "interface", run: "var c interface{ Close() } = b; c.Close()", main: "run(b); b.Use(); b.Close()", deadlock: true},
		// The two calls use different objects, or the same one with a different name.
		{name: "twoobjects", main: "b.Close(); newBox(\"\").Use()"},
		{name: "deferredother", main: "defer b.Close(); c := newBox(\"\"); c.Close(); b.Use()"},
		{name: "goroutineother", main: "c := newBox(\"\"); go c.Close(); b.Use()"},
		{name: "variables", main: "first.Close(); second.Use()"},
		{name: "literalother", main: "c := newBox(\"\"); func() { c.Close() }(); b.Use()"},
		{name: "loopnew", main: "for range 2 { c := newBox(\"\"); c.Use(); c.Close() }"},
		{name: "loopbefore", main: "for range 2 { b.Use() }; b.Close()"},
		{name: "alias", main: "c := b; c.Close(); b.Use()", deadlock: true},
		{name: "loaded", main: "o := &outer{b}; o.box.Close(); b.Use()", deadlock: true},
		{name: "copyouter", main: "o := &outer{b}; p := *o; p.Close(); o.Use()", deadlock: true},
		{name: "sharedobject", main: "getBox(false).Close(); getBox(false).Use()", deadlock: true},
		{name: "copyvalue", main: "b.Close(); c := &box{closed: b.closed}; c.done.Store(b.done.Load()); c.Use()", deadlock: true},
		{name: "copyall", main: "b.Close(); c := *b; c.Use()", deadlock: true},
		{name: "loopsame", main: "for range 2 { b.Use(); b.Close() }", deadlock: true},
		{name: "loopprevious", main: "var c *box; for i := range 2 { if i > 0 { c.Use() }; c = newBox(\"\"); c.Close() }", deadlock: true},
		{name: "loopkept", main: "var c *box; f := func() { println(c) }; for range 2 { d := c; c = newBox(\"\"); if d != nil { d.Use() }; c.Close(); f() }", deadlock: true},
	}
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n"}
	for _, tc := range cases {
		files["field/"+tc.name+"/main.go"] = fmt.Sprintf(orderProgram, "b.closed", tc.run, tc.main)
		files["atomic/"+tc.name+"/main.go"] = fmt.Sprintf(orderProgram, "b.done.Load()", tc.run, tc.main)
	}
	dir := clitest.WriteModule(t, files)
	proven := make(map[string]bool)
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=locks", "./...").Findings {
		if f.Rule == report.RuleSelfDeadlock && f.Confidence == report.ConfidenceProven {
			program := filepath.Dir(f.File)
			proven[filepath.Join(filepath.Base(filepath.Dir(program)), filepath.Base(program))] = true
		}
	}
	for _, kind := range []string{"field", "atomic"} {
		for _, tc := range cases {
			name := filepath.Join(kind, tc.name)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				// The limit starts here, because a parallel subtest can wait a long time for the other tests.
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
				defer cancel()
				binary := filepath.Join(t.TempDir(), "program")
				build := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", binary, "./"+name)
				build.Dir = dir
				if out, err := build.CombinedOutput(); err != nil {
					t.Fatalf("the program does not build: %v\n%s", err, out)
				}
				out, err := exec.CommandContext(ctx, binary).CombinedOutput()
				if stops := err != nil && strings.Contains(string(out), "all goroutines are asleep"); stops != tc.deadlock {
					t.Fatalf("the program has a deadlock: %v, want %v: %v\n%s", stops, tc.deadlock, err, out)
				}
				if proven[name] != tc.deadlock {
					t.Errorf("the deadlock has a proof: %v, want %v", proven[name], tc.deadlock)
				}
			})
		}
	}
}
