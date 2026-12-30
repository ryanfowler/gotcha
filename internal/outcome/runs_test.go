package outcome

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
)

func runToMark(t *testing.T, src, fnName string) (hasConflict, runs bool, elapsed time.Duration) {
	t.Helper()
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": src})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testrunto",
		Doc:      "runs runTo on mark",
		Requires: []*analysis.Analyzer{engine.Analyzer, Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			res := pass.ResultOf[Analyzer].(*Results)
			prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
			var target ssa.Instruction
			for _, fn := range prog.Funcs {
				if fn.Name() == fnName {
					engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
						if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil && call.Call.StaticCallee().Name() == "mark" {
							target = call
							return true
						}
						return false
					})
				}
			}
			if target == nil {
				t.Fatalf("target call in %s not found", fnName)
			}
			start := time.Now()
			conflict, ok := res.runTo(target)
			elapsed = time.Since(start)
			hasConflict, runs = conflict != nil, ok
			return nil, nil
		},
	}, "p")
	return hasConflict, runs, elapsed
}

// TestRunToCallerExplosion checks that runTo stays fast when many chains of callers lead to a function.
func TestRunToCallerExplosion(t *testing.T) {
	t.Parallel()
	const levels = 6
	const callsPerLevel = 15

	build := func(topBody string, withMutual bool) string {
		var b strings.Builder
		b.WriteString("package p\n\ntype State struct { X int }\n\nfunc mark() {}\n\nfunc f0(s *State) { mark() }\n")
		for lvl := 1; lvl < levels; lvl++ {
			fmt.Fprintf(&b, "\nfunc f%d(s *State, n int) {\n", lvl)
			for c := range callsPerLevel {
				fmt.Fprintf(&b, "\tif n == %d { f%d(s", c, lvl-1)
				if lvl > 1 {
					b.WriteString(", n")
				}
				b.WriteString(") }\n")
			}
			if withMutual && lvl+1 < levels {
				fmt.Fprintf(&b, "\tif n == 99 { f%d(s, n) }\n", lvl+1)
			}
			b.WriteString("}\n")
		}
		fmt.Fprintf(&b, "\nfunc Entry(s *State, n int) {\n%s\n}\n", topBody)
		return b.String()
	}

	for _, tc := range []struct {
		name         string
		topBody      string
		withMutual   bool
		wantRuns     bool
		wantConflict bool
	}{
		{
			name:         "conflicting entry",
			topBody:      "\tif s.X == 1 {\n\t\tif s.X == 2 {\n\t\t\tf5(s, n)\n\t\t}\n\t}",
			wantRuns:     true,
			wantConflict: true,
		},
		{
			name:         "dead entry",
			topBody:      "\tif n > 10 {\n\t\tif n < 5 {\n\t\t\tf5(s, n)\n\t\t}\n\t}",
			wantRuns:     false,
			wantConflict: false,
		},
		{
			name:         "mutual callers with conflicting entry",
			topBody:      "\tif s.X == 1 {\n\t\tif s.X == 2 {\n\t\t\tf5(s, n)\n\t\t}\n\t}",
			withMutual:   true,
			wantRuns:     true,
			wantConflict: true,
		},
		{
			name:         "mutual callers with dead entry",
			topBody:      "\tif n > 10 {\n\t\tif n < 5 {\n\t\t\tf5(s, n)\n\t\t}\n\t}",
			withMutual:   true,
			wantRuns:     false,
			wantConflict: false,
		},
		{
			name:         "mutual callers without entry",
			topBody:      "",
			withMutual:   true,
			wantRuns:     true,
			wantConflict: false,
		},
		{
			name:         "mutual callers with clean entry",
			topBody:      "\tf5(s, n)",
			withMutual:   true,
			wantRuns:     true,
			wantConflict: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			conflict, runs, elapsed := runToMark(t, build(tc.topBody, tc.withMutual), "f0")
			t.Logf("%s: runTo took %v (runs=%t conflict=%t)", tc.name, elapsed, runs, conflict)
			if runs != tc.wantRuns || conflict != tc.wantConflict {
				t.Fatalf("got runs=%t conflict=%t, want %t, %t", runs, conflict, tc.wantRuns, tc.wantConflict)
			}
		})
	}
}

// TestRunToPrefersCleanChain checks that runTo returns no conflict when one caller chain has none and another has a conflict.
func TestRunToPrefersCleanChain(t *testing.T) {
	t.Parallel()
	const src = `package p

type State struct { X int }

func mark() {}

func leaf() { mark() }

func conflicted(s *State) {
	if s.X == 1 {
		if s.X == 2 {
			leaf()
		}
	}
}

func clean() { leaf() }

func Entry(s *State, ok bool) {
	if ok {
		conflicted(s)
	} else {
		clean()
	}
}
`
	conflict, runs, _ := runToMark(t, src, "leaf")
	if !runs || conflict {
		t.Fatalf("got runs=%t conflict=%t, want true, false", runs, conflict)
	}
}
