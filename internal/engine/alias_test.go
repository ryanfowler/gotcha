package engine_test

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/ryanfowler/gotcha/internal/engine"
)

func TestResultAliasesParamBacking(t *testing.T) {
	const src = `package p

import "io"

type cfg struct{ x int }
type item struct{ v int }
type buf struct {
	data  []byte
	n     int
	err   error
	cfg   *cfg
	w     io.Writer
	conns map[string]*cfg
	items []*item
	sub   struct{ raw [16]byte }
}

func (b *buf) Bytes() []byte               { return b.data[:b.n] }
func (b *buf) View() []byte                { return b.Bytes()[:1] }
func (b *buf) RawSlice() []byte            { return b.sub.raw[:] }
func (b *buf) InlinePtr() *[16]byte        { return &b.sub.raw }
func (b *buf) BytesOK() ([]byte, bool)     { return b.data, b.n > 0 }
func DerefSlice(p *[]byte) []byte          { return (*p)[:1] }
func (b *buf) Err() error                  { return b.err }
func (b *buf) Cfg() *cfg                   { return b.cfg }
func (b *buf) Writer() io.Writer           { return b.w }
func (b *buf) Conn(k string) *cfg          { return b.conns[k] }
func (b *buf) Item(i int) *item            { return b.items[i] }
func (b *buf) CopyBytes() []byte           { return append([]byte(nil), b.data...) }
func (b *buf) Take() []byte                { out := b.data; b.data = nil; return out }
func (b *buf) DeferTake() []byte           { defer func() { b.data = nil }(); return b.data }
func (b *buf) MutateMap() []byte           { b.conns["k"] = nil; return b.data }
func (b *buf) SpawnAndReturn() []byte      { go func(x *buf) { x.data = nil }(b); return b.data }
func (b *buf) Len() int                    { return b.n }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	conf := types.Config{Importer: importer.Default()}
	pkg := types.NewPackage("p", "p")
	ssaPkg, _, err := ssautil.BuildPackage(&conf, fset, pkg, []*ast.File{file}, ssa.InstantiateGenerics)
	if err != nil {
		t.Fatal(err)
	}
	funcs := make(map[string]*ssa.Function)
	for _, m := range ssaPkg.Members {
		if fn, ok := m.(*ssa.Function); ok {
			funcs[fn.Name()] = fn
		}
		if tp, ok := m.(*ssa.Type); ok {
			for _, ms := range []*types.MethodSet{
				ssaPkg.Prog.MethodSets.MethodSet(tp.Type()),
				ssaPkg.Prog.MethodSets.MethodSet(types.NewPointer(tp.Type())),
			} {
				for i := range ms.Len() {
					fn := ssaPkg.Prog.MethodValue(ms.At(i))
					if fn != nil {
						funcs[fn.Name()] = fn
					}
				}
			}
		}
	}

	cases := []struct {
		name    string
		resIdx  int
		wantIdx int
		wantOK  bool
	}{
		{"Bytes", 0, 0, true},
		{"View", 0, 0, true},
		{"RawSlice", 0, 0, true},
		{"InlinePtr", 0, 0, true},
		{"BytesOK", 0, 0, true},
		{"BytesOK", 1, -1, false},
		{"DerefSlice", 0, 0, true},
		{"Err", 0, -1, false},
		{"Cfg", 0, -1, false},
		{"Writer", 0, -1, false},
		{"Conn", 0, -1, false},
		{"Item", 0, -1, false},
		{"CopyBytes", 0, -1, false},
		{"Take", 0, -1, false},
		{"DeferTake", 0, -1, false},
		{"MutateMap", 0, -1, false},
		{"SpawnAndReturn", 0, -1, false},
		{"Len", 0, -1, false},
	}
	for _, tc := range cases {
		fn := funcs[tc.name]
		if fn == nil {
			t.Fatalf("missing SSA function %s", tc.name)
		}
		gotIdx, gotOK := engine.ResultAliasesParamBacking(fn, tc.resIdx)
		if gotOK != tc.wantOK || (tc.wantOK && gotIdx != tc.wantIdx) {
			t.Errorf("%s[%d]: got (%d, %v), want (%d, %v)", tc.name, tc.resIdx, gotIdx, gotOK, tc.wantIdx, tc.wantOK)
		}
	}
}
