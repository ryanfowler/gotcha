package engine

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

type fakeWSImporter struct {
	wsPkg *types.Package
	base  types.Importer
}

func (f *fakeWSImporter) Import(path string) (*types.Package, error) {
	if path == "github.com/gorilla/websocket" {
		return f.wsPkg, nil
	}
	return f.base.Import(path)
}

func buildWebsocketSSA(t *testing.T, src string) *ssa.Package {
	t.Helper()
	fset := token.NewFileSet()
	wsFile, err := parser.ParseFile(fset, "conn.go", `package websocket

type Conn struct{}

func (c *Conn) WriteJSON(v any) error                    { return nil }
func (c *Conn) WriteMessage(kind int, data []byte) error { return nil }
func (c *Conn) ReadMessage() (int, []byte, error)        { return 0, nil, nil }
func (c *Conn) Close() error                             { return nil }
`, 0)
	if err != nil {
		t.Fatal(err)
	}
	wsConf := types.Config{Importer: importer.Default()}
	wsPkg, err := wsConf.Check("github.com/gorilla/websocket", fset, []*ast.File{wsFile}, nil)
	if err != nil {
		t.Fatal(err)
	}

	file, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	conf := types.Config{Importer: &fakeWSImporter{wsPkg: wsPkg, base: importer.Default()}}
	pkg := types.NewPackage("example.com/p", "p")
	ssaPkg, _, err := ssautil.BuildPackage(&conf, fset, pkg, []*ast.File{file}, ssa.BuilderMode(0))
	if err != nil {
		t.Fatal(err)
	}
	return ssaPkg
}

func TestExclusiveCallBoundWebsocketMethod(t *testing.T) {
	const src = `package p

import "github.com/gorilla/websocket"

func directWrite(conn *websocket.Conn, payload any) {
	_ = conn.WriteJSON(payload)
}

func boundWrite(conn *websocket.Conn, payload any) {
	fn := conn.WriteJSON
	_ = fn(payload)
}

func boundReadZeroArgs(conn *websocket.Conn) {
	fn := conn.ReadMessage
	_, _, _ = fn()
}

func directClose(conn *websocket.Conn) {
	_ = conn.Close()
}
`
	ssaPkg := buildWebsocketSSA(t, src)

	tests := []struct {
		fn       string
		wantPart string
	}{
		{"directWrite", "writer"},
		{"boundWrite", "writer"},
		{"boundReadZeroArgs", "reader"},
		{"directClose", ""},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			fn := ssaPkg.Func(tt.fn)
			if fn == nil {
				t.Fatalf("missing func %s", tt.fn)
			}
			connParam := fn.Params[0]
			var calls []*ssa.Call
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					if c, ok := instr.(*ssa.Call); ok {
						calls = append(calls, c)
					}
				}
			}
			if len(calls) != 1 {
				t.Fatalf("expected 1 call in %s, got %d", tt.fn, len(calls))
			}
			obj, lim := ExclusiveCall(calls[0].Common())
			if tt.wantPart == "" {
				if lim != nil || obj != nil {
					t.Fatalf("ExclusiveCall = (%v, %v), want (nil, nil)", obj, lim)
				}
				return
			}
			if lim == nil {
				t.Fatalf("ExclusiveCall returned nil limit, want %q", tt.wantPart)
			}
			if lim.Part != tt.wantPart {
				t.Errorf("limit.Part = %q, want %q", lim.Part, tt.wantPart)
			}
			if obj != connParam {
				t.Errorf("object = %v (%T), want conn param %v", obj, obj, connParam)
			}
		})
	}
}
