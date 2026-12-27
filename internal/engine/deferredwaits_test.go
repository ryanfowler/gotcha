package engine

import (
	"fmt"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
)

// TestDeferredWaits compares a deferred call with a direct call at the end of the function. The code between the defer statement
// and the end has the same effect on both.
func TestDeferredWaits(t *testing.T) {
	const head = `package p

import (
	"context"
	"log"
	"os"
	"sync"
)

type logger interface{ Print(string) }

type store struct {
	mu   sync.Mutex
	n    int
	c    chan int
	wg   sync.WaitGroup
	hook func()
	out  logger
}

func mark() {}
func (s *store) log()   { log.Println(s.n) }
func (s *store) count() { s.mu.Lock(); defer s.mu.Unlock(); s.n++; os.Getpid() }
func (s *store) print() { s.out.Print("done") }
func (s *store) empty() {}
func (s *store) enter() { <-s.c }
func (s *store) maybe() { if s.n > 0 { <-s.c } }
`
	type answer struct {
		wait Wait
		turn bool
	}
	var src strings.Builder
	src.WriteString(head)
	params := "(s *store, ctx context.Context, b, shared bool)"
	cases := []struct {
		name, code string
		want       answer
		call       bool // the code is one call, so a later defer statement can have it too
	}{
		{"nothing", "s.n++", answer{NoWait, false}, false},
		{"cancel", "cancel()", answer{NoWait, false}, true},
		{"log", "s.log()", answer{NoWait, false}, true},
		{"count", "s.count()", answer{NoWait, false}, true},
		{"print", "s.print()", answer{NoWait, false}, true},
		{"empty", "s.empty()", answer{NoWait, false}, true},
		{"unlock", "s.mu.Unlock()", answer{NoWait, false}, true},
		{"hook", "s.hook()", answer{MayWait, true}, true},
		{"group", "s.wg.Wait()", answer{Waits, false}, true},
		{"enter", "s.enter()", answer{Waits, true}, true},
		{"maybe", "s.maybe()", answer{MayWait, true}, true},
		{"receive", "<-s.c", answer{Waits, true}, false},
		{"send", "s.c <- 1", answer{MayWait, true}, false},
	}
	for _, tc := range cases {
		start := "\nfunc %s" + params + " { _, cancel := context.WithCancel(ctx); _ = cancel; "
		fmt.Fprintf(&src, start+"%s; mark() }\n", tc.name+"Direct", tc.code)
		fmt.Fprintf(&src, start+"defer mark(); %s }\n", tc.name+"Deferred", tc.code)
		if tc.call {
			fmt.Fprintf(&src, start+"defer mark(); defer %s }\n", tc.name+"Later", tc.code)
		}
	}
	ends := []struct {
		name, code string
		want       Wait
	}{
		// One end without a wait is sufficient for a run without a wait.
		{"early", "defer mark(); if b { return }; s.wg.Wait()", NoWait},
		{"each", "defer mark(); if b { s.wg.Wait(); return }; <-s.c", Waits},
		// No run has the defer statement and the early end.
		{"opposite", "if shared { defer mark() }; if !shared { return }; s.wg.Wait()", Waits},
		{"inBranch", "if shared { defer mark(); s.wg.Wait(); return }; s.n++", Waits},
		// A later defer statement that some runs do not have.
		{"laterInBranch", "defer mark(); if b { defer s.wg.Wait() }", MayWait},
		{"laterInLoop", "defer mark(); for range s.n { defer s.wg.Wait() }", MayWait},
		{"earlier", "defer s.wg.Wait(); defer mark()", NoWait},
		{"before", "<-s.c; defer mark()", Waits},
		{"panics", "defer mark(); panic(1)", NoWait},
	}
	for _, tc := range ends {
		fmt.Fprintf(&src, "\nfunc %s%s { %s }\n", tc.name, params, tc.code)
	}
	prog := buildProgram(t, src.String())
	answerOf := func(name string) answer {
		t.Helper()
		var at ssa.Instruction
		AnyInstr(srcFunc(t, prog.SSA, name), func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			if ok && call.Common().StaticCallee() != nil && call.Common().StaticCallee().Name() == "mark" {
				at = instr
			}
			return at != nil
		})
		if at == nil {
			t.Fatalf("%s: no call of mark", name)
		}
		return answer{prog.WaitsBefore(at), prog.TurnBefore(at)}
	}
	for _, tc := range cases {
		forms := []string{"Direct", "Deferred"}
		if tc.call {
			forms = append(forms, "Later")
		}
		for _, form := range forms {
			if got := answerOf(tc.name + form); got != tc.want {
				t.Errorf("%s: got %v, want %v", tc.name+form, got, tc.want)
			}
		}
	}
	for _, tc := range ends {
		if got := answerOf(tc.name).wait; got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
