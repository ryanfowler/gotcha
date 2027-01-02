package outcome

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/ryanfowler/gotcha/internal/analyzertest"
	"github.com/ryanfowler/gotcha/internal/engine"
)

// namedNode is a Node with names for the next nodes.
type namedNode struct {
	Kind Kind
	End  bool
	Next []string
}

func TestSure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		nodes map[string]*namedNode
		want  bool // for the node "start"
	}{
		{"end", map[string]*namedNode{"start": {End: true}}, true},
		{"nothing", map[string]*namedNode{"start": {}}, false},
		{"any", map[string]*namedNode{"start": {Next: []string{"no", "yes"}}, "no": {}, "yes": {End: true}}, true},
		{"all", map[string]*namedNode{"start": {Kind: All, Next: []string{"no", "yes"}}, "no": {}, "yes": {End: true}}, false},
		{"all sides", map[string]*namedNode{"start": {Kind: All, Next: []string{"a", "b"}}, "a": {End: true}, "b": {End: true}}, true},
		{"first", map[string]*namedNode{"start": {Kind: First, Next: []string{"yes", "no"}}, "no": {}, "yes": {End: true}}, true},
		{"second", map[string]*namedNode{"start": {Kind: First, Next: []string{"no", "yes"}}, "no": {}, "yes": {End: true}}, false},
		{"only the second is possible", map[string]*namedNode{"start": {Kind: First, Next: []string{"yes"}}, "yes": {End: true}}, true},
		{"in the loop", map[string]*namedNode{
			"start": {Kind: Loop, Next: []string{"body", "after"}}, "body": {Next: []string{"start", "yes"}}, "yes": {End: true}, "after": {},
		}, true},
		{"after the loop", map[string]*namedNode{
			"start": {Kind: Loop, Next: []string{"body", "after"}}, "body": {Next: []string{"start"}}, "after": {End: true},
		}, true},
		{"the loop prevents it", map[string]*namedNode{
			"start": {Kind: Loop, Next: []string{"body", "after"}}, "body": {}, "after": {End: true},
		}, false},
		{"the loop possibly prevents it", map[string]*namedNode{
			"start": {Kind: Loop, Next: []string{"body", "after"}}, "body": {Kind: All, Next: []string{"start", "no"}}, "no": {}, "after": {End: true},
		}, false},
		{"two loops", map[string]*namedNode{
			"start": {Kind: Loop, Next: []string{"inner", "after"}}, "inner": {Kind: Loop, Next: []string{"body", "start"}},
			"body": {Next: []string{"inner"}}, "after": {End: true},
		}, true},
		{"the inner loop prevents it", map[string]*namedNode{
			"start": {Kind: Loop, Next: []string{"inner", "after"}}, "inner": {Kind: Loop, Next: []string{"no", "start"}}, "no": {}, "after": {End: true},
		}, false},
		{"a loop that possibly has no iteration", map[string]*namedNode{
			"start": {Kind: Ends, Next: []string{"yes", "after"}}, "yes": {End: true}, "after": {},
		}, false},
		{"after a loop that possibly has no iteration", map[string]*namedNode{
			"start": {Kind: Ends, Next: []string{"body", "after"}}, "body": {Next: []string{"start"}}, "after": {End: true},
		}, true},
		{"on each way through such a loop", map[string]*namedNode{
			"start": {Kind: Ends, Next: []string{"yes", "after"}}, "yes": {End: true}, "after": {End: true},
		}, true},
		{"a cycle without an end", map[string]*namedNode{"start": {Next: []string{"start"}}}, false},
	} {
		names := slices.Sorted(maps.Keys(tc.nodes))
		nodes := make([]Node, len(names))
		for i, name := range names {
			n := tc.nodes[name]
			nodes[i] = Node{Kind: n.Kind, End: n.End}
			for _, next := range n.Next {
				nodes[i].Next = append(nodes[i].Next, slices.Index(names, next))
			}
		}
		if got := Sure(nodes)[slices.Index(names, "start")]; got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}

// TestIsFilled checks which buffers of a caller have no data of the program.
func TestIsFilled(t *testing.T) {
	t.Parallel()
	const code = `package demo

type key struct{ data [2]byte }

func use([]byte) {}

func empty()         { use(make([]byte, 2)) }
func emptyVariable() { var data [2]byte; use(data[:]) }
func element()       { data := make([]byte, 2); data[0] = 'a'; use(data) }
func literal()       { use([]byte{'a', 'b'}) }
func copied()        { data := make([]byte, 2); copy(data, "ab"); use(data) }
func field()         { k := &key{[2]byte{'a', 'b'}}; use(k.data[:]) }
func parameter(k *key) { use(k.data[:]) }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "demo.go", code, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg, _, err := ssautil.BuildPackage(&types.Config{}, fset, types.NewPackage("demo", "demo"), []*ast.File{file}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"empty": true, "emptyVariable": true, "element": false, "literal": false, "copied": false, "field": false, "parameter": false,
	} {
		for _, b := range pkg.Func(name).Blocks {
			for _, instr := range b.Instrs {
				if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() == pkg.Func("use") {
					if got := isFilled(call.Call.Args[0], false); got != want {
						t.Errorf("%s: got %t, want %t", name, got, want)
					}
				}
			}
		}
	}
}

func TestWayToReturn(t *testing.T) {
	t.Parallel()
	const src = `package p

func start()
func stop()

func forcedMany(flags []bool) {
	if flags[0] {
		return
	}
	start()
	if flags[1] {
		return
	}
	if flags[2] {
		return
	}
}

func SingleParam(flags []bool) {
	start()
	if flags[0] {
		return
	}
	if flags[1] {
		return
	}
}

func impossible(x *int) {
	if x == nil {
		return
	}
	start()
	if x == nil {
		return
	}
}

func stopped() {
	start()
	stop()
}

func work()

func limitedImpossible(x *int, flags []bool) {
	if x == nil {
		return
	}
	start()
	if flags[0] { work() }
	if flags[1] { work() }
	if flags[2] { work() }
	if flags[3] { work() }
	if flags[4] { work() }
	if flags[5] { work() }
	if flags[6] { work() }
	if flags[7] { work() }
	if flags[8] { work() }
	if flags[9] { work() }
	if flags[10] { work() }
	if flags[11] { work() }
	if x == nil {
		return
	}
}

func loopEmpty(items []int, flags []bool) {
	start()
	for _, x := range items {
		if x > 0 {
			return
		}
	}
	if flags[0] {
		return
	}
}

func loopStop(items []int) {
	start()
	for _, x := range items {
		if x > 0 {
			stop()
		}
		if x < 0 {
			return
		}
	}
}

func selectCases(c1, c2 chan int) {
	start()
	select {
	case <-c1:
		return
	case <-c2:
		stop()
		return
	default:
		return
	}
}

func gotoCases(a, b bool) {
	start()
	if a {
		goto end1
	}
	if b {
		goto end2
	}
	return
end1:
	return
end2:
	stop()
	return
}

func panicCase(a, b bool) {
	start()
	if a {
		panic("boom")
	}
	if b {
		return
	}
}

func correlated(a, b bool) {
	if a {
		return
	}
	start()
	if a && b {
		return
	}
	if !a && b {
		return
	}
}

func sameBlock() {
	start()
}

func mixedAnyAll(cond bool) error {
	start()
	if cond {
		if err := fail(); err != nil {
			return err
		}
		return nil
	}
	return nil
}

func fail() error
`
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": src, "p/p.s": ""})
	want := map[string]struct {
		n    int
		sure bool
	}{
		"forcedMany":        {n: 3, sure: true},
		"SingleParam":       {n: 1, sure: true},
		"impossible":        {n: 1, sure: true},
		"stopped":           {n: 0, sure: false},
		"limitedImpossible": {n: 1, sure: true},
	}
	// Reference implementation (original WayToReturn) to check exact equivalence.
	wayToReturnRef := func(r *Results, from ssa.Instruction, rets []*ssa.Return, stop func(ssa.Instruction) bool, blocked func(from, to *ssa.BasicBlock) bool) (reached []*ssa.Return, open *Open) {
		for _, ret := range rets {
			step, found := r.WayPast(from, ret, stop, blocked)
			if !found {
				continue
			}
			if step == nil {
				return []*ssa.Return{ret}, nil
			}
			if reached = append(reached, ret); open == nil {
				open = step
			}
		}
		isSure := func(list []*ssa.Return) bool {
			step, found := r.wayPast(from, func(instr ssa.Instruction) bool {
				ret, ok := instr.(*ssa.Return)
				return ok && slices.Contains(list, ret)
			}, stop, blocked)
			return found && step == nil
		}
		if len(reached) < 2 || !isSure(reached) {
			return reached[:min(1, len(reached))], open
		}
		for _, ret := range slices.Clone(reached) {
			others := slices.DeleteFunc(slices.Clone(reached), func(other *ssa.Return) bool { return other == ret })
			if isSure(others) {
				reached = others
			}
		}
		return reached, nil
	}
	sameOpen := func(a, b *Open) bool {
		if a == nil || b == nil {
			return a == b
		}
		return *a == *b
	}
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testwaytoreturn",
		Doc:      "checks WayToReturn",
		Requires: []*analysis.Analyzer{engine.Analyzer, Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			prog := pass.ResultOf[engine.Analyzer].(*engine.Program)
			res := pass.ResultOf[Analyzer].(*Results)
			for _, fn := range prog.Funcs {
				var from ssa.Instruction
				var rets []*ssa.Return
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						if call, ok := instr.(*ssa.Call); ok && call.Call.StaticCallee() != nil && call.Call.StaticCallee().Name() == "start" {
							from = call
						}
						if ret, ok := instr.(*ssa.Return); ok {
							rets = append(rets, ret)
						}
					}
				}
				if from == nil {
					continue
				}
				isStop := func(instr ssa.Instruction) bool {
					call, ok := instr.(*ssa.Call)
					return ok && call.Call.StaticCallee() != nil && call.Call.StaticCallee().Name() == "stop"
				}
				for _, blocked := range []func(from, to *ssa.BasicBlock) bool{
					nil,
					func(f, to *ssa.BasicBlock) bool { return len(f.Succs) == 2 && to == f.Succs[0] },
				} {
					got, gotOpen := res.WayToReturn(from, rets, isStop, blocked)
					ref, refOpen := wayToReturnRef(res, from, rets, isStop, blocked)
					if !slices.Equal(got, ref) || !sameOpen(gotOpen, refOpen) {
						t.Errorf("%s (blocked=%t): got (%d rets, %v), ref (%d rets, %v)",
							fn.Name(), blocked != nil, len(got), gotOpen, len(ref), refOpen)
					}
					if blocked == nil {
						if w, ok := want[fn.Name()]; ok {
							if len(got) != w.n || (len(got) > 0 && (gotOpen == nil) != w.sure) {
								t.Errorf("%s: got %d returns (open=%v), want %d (sure=%v)", fn.Name(), len(got), gotOpen, w.n, w.sure)
							}
						}
					}
				}
			}
			return nil, nil
		},
	}, "p")
}
