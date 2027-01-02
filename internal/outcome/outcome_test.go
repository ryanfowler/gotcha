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

// TestBoundMethodFactExport checks that a method used as a bound method value
// exports facts from the method itself (with the receiver at Param 0), not from
// the synthetic $bound wrapper whose parameter indices are shifted.
func TestBoundMethodFactExport(t *testing.T) {
	t.Parallel()
	const pSrc = `package p

import "os"

type Writer struct{}

func (w *Writer) Open(name string, flag bool) error {
	if flag {
		_, err := os.Open(name)
		return err
	}
	return nil
}

func Use(w *Writer, name string, flag bool) error {
	fn := w.Open
	return fn(name, flag)
}
`
	const qSrc = `package q

import "p"

func Call(w *p.Writer, name string, flag bool) error {
	return w.Open(name, flag)
}
`
	dir := analyzertest.WriteFiles(t, map[string]string{"p/p.go": pSrc, "p/p.s": "", "q/q.go": qSrc, "q/q.s": ""})
	analyzertest.Run(t, dir, &analysis.Analyzer{
		Name:     "testboundfact",
		Doc:      "checks CanFail parameter index for bound methods",
		Requires: []*analysis.Analyzer{Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			if pass.Pkg.Path() != "q" {
				return nil, nil
			}
			res := pass.ResultOf[Analyzer].(*Results)
			var openFn *ssa.Function
			for _, fn := range res.prog.Funcs {
				if fn.Name() == "Call" {
					for _, b := range fn.Blocks {
						for _, instr := range b.Instrs {
							if call, ok := instr.(*ssa.Call); ok {
								openFn = call.Call.StaticCallee()
							}
						}
					}
				}
			}
			if openFn == nil {
				t.Fatal("missing call to (*Writer).Open")
			}
			ways := res.failures.waysOf(openFn)
			if len(ways) == 0 {
				t.Fatalf("missing CanFail ways for %v", openFn)
			}
			for _, w := range ways {
				for _, need := range w.Needs {
					if need.Param != 2 {
						t.Errorf("got Param=%d in %+v, want 2 (flag, not shifted by $bound)", need.Param, w)
					}
				}
			}
			return nil, nil
		},
	}, "q")
}
