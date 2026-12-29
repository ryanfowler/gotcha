package engine

import (
	"go/importer"
	"go/token"
	"go/types"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/ssa"
)

// TestStdlibModelNames checks that the model has no name that does not exist. Some names are
// the same for similar types; such a name must exist for one of them.
func TestStdlibModelNames(t *testing.T) {
	similar := map[string]string{"math/rand": "math/rand", "math/rand/v2": "math/rand", "math/big": "math/big", "encoding/binary": "encoding/binary"}
	imp := importer.ForCompiler(token.NewFileSet(), "source", nil)
	exists := func(pkg *types.Package, fn stdlibFunc) bool {
		if fn.recv == "" {
			_, ok := pkg.Scope().Lookup(fn.name).(*types.Func)
			return ok
		}
		recv := pkg.Scope().Lookup(fn.recv)
		if recv == nil {
			return false
		}
		m, _, _ := types.LookupFieldOrMethod(recv.Type(), true, pkg, fn.name)
		_, ok := m.(*types.Func)
		return ok
	}
	found, missing := make(map[string]bool), make(map[string]bool)
	for path, funcs := range stdlibModel {
		pkg, err := imp.Import(path)
		if err != nil {
			t.Fatal(err)
		}
		for fn := range funcs {
			group := path + "." + fn.recv
			if name, ok := similar[path]; ok && fn.recv != "" {
				group = name
			}
			if exists(pkg, fn) {
				found[group+"."+fn.name] = true
			} else {
				missing[group+"."+fn.name] = true
			}
		}
	}
	for name := range missing {
		if !found[name] {
			t.Errorf("the model has %s, which does not exist", name)
		}
	}
}

const stdlibSrc = `package p

import (
	"bytes"
	"container/heap"
	"container/list"
	"container/ring"
	"encoding/binary"
	"math/big"
	"math/rand"
	"slices"
	"sort"
)

type ints []int

func (h ints) Len() int           { return len(h) }
func (h ints) Less(i, j int) bool { return h[i] < h[j] }
func (h ints) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *ints) Push(x any)        { *h = append(*h, x.(int)) }
func (h *ints) Pop() any          { return nil }

type locked struct{ ints }

func bufferWrite(buf *bytes.Buffer, p []byte) { buf.Write(p) }
func bufferLen(buf *bytes.Buffer) int         { return buf.Len() }
func bufferBound(buf *bytes.Buffer) func() int { return buf.Len }
func sortSlice(s []int)                       { sort.Slice(s, nil) }
func insert(s []int)                          { slices.Insert(s, 0, 1) }
func heapPush(h *ints)                        { heap.Push(h, 1) }
func heapFix(h *ints)                         { heap.Fix(h, 1) }
func heapOther(h *locked)                     { heap.Push(h, 1) }
func moveToFront(l *list.List, e *list.Element) { l.MoveToFront(e) }
func link(r, s *ring.Ring)                    { r.Link(s) }
func put(b []byte)                            { binary.BigEndian.PutUint16(b, 1) }
func putInvoke(o binary.ByteOrder, b []byte)  { o.PutUint16(b, 1) }
func quoRem(z, x, y, r *big.Int)              { z.QuoRem(x, y, r) }
func lsh(z, x *big.Int)                       { z.Lsh(x, 1) }
func fillBytes(x *big.Int, b []byte)          { x.FillBytes(b) }
func intn(r *rand.Rand)                       { r.Intn(1) }
func seed(r *rand.Rand)                       { r.Seed(1) }
func grow(s []int)                            { slices.Grow(s, 1) }
`

func TestStdlibUses(t *testing.T) {
	prog := buildSSA(t, stdlibSrc)
	kinds := map[Memory]string{Object: "object", MapEntries: "entries", Elements: "elements", FirstElements: "first",
		SpareElements: "spare", ElementOrder: "order", Delegate: "delegate"}
	for name, want := range map[string]string{
		"bufferWrite": "write buf object",
		"bufferLen":   "read buf object",
		"bufferBound": "",
		"sortSlice":   "write s elements",
		"insert":      "write s spare",
		"heapPush":    "write h object, write h elements",
		"heapFix":     "write h elements",
		"heapOther":   "",
		"moveToFront": "write l order",
		"link":        "write r object next",
		"put":         "write b first",
		"putInvoke":   "write b first",
		"quoRem":      "write z object, read x object, read y object, write r object",
		"lsh":         "write z object, read x object",
		"fillBytes":   "read x object, write b elements",
		"intn":        "write r delegate",
		"seed":        "write r object",
		"grow":        "",
	} {
		var got []string
		for _, b := range srcFunc(t, prog, name).Blocks {
			for _, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok {
					continue
				}
				for use := range StdlibUses(&call.Call) {
					verb := "read"
					if use.Write {
						verb = "write"
					}
					got = append(got, strings.TrimSpace(strings.Join([]string{verb, use.Value.Name(), kinds[use.Memory], use.Field}, " ")))
				}
			}
		}
		if got := strings.Join(got, ", "); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestIsTimerChannel(t *testing.T) {
	prog := buildSSA(t, `package p

import "time"

type own struct{ C chan time.Time }

func timer(t *time.Timer)   { <-t.C }
func ticker(t *time.Ticker) { <-t.C }
func after()                { <-time.After(1) }
func field(o *own)          { <-o.C }
func param(c chan int)      { <-c }
`)
	var got []string
	for _, name := range []string{"timer", "ticker", "after", "field", "param"} {
		recv, ok := findInstr(srcFunc(t, prog, name), func(x *ssa.UnOp) bool { return x.Op == token.ARROW })
		if !ok {
			t.Fatalf("%s: no receive", name)
		}
		if IsTimerChannel(recv.X) {
			got = append(got, name)
		}
	}
	if want := []string{"timer", "ticker", "after"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestIsStdlibPkg(t *testing.T) {
	out, err := exec.Command("go", "list", "std").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range strings.Fields(string(out)) {
		if !strings.HasPrefix(path, "vendor/") && !IsStdlibPkg(path) {
			t.Errorf("the list of the standard library does not have %s", path)
		}
	}
	for _, path := range []string{"", "container", "container/app", "container/internal/lib", "go", "go/app", "log/app", "example.com/internal/log", "example.com/log"} {
		if IsStdlibPkg(path) {
			t.Errorf("%q is in the standard library", path)
		}
	}
}
