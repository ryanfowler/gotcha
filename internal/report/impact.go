package report

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// Confidence levels of a finding.
const (
	// ConfidenceProven: the code that gotcha analyzed is sufficient. Each
	// run that does the evidence steps in the given order has the defect.
	// It does not tell that such a run is frequent, or that the input of
	// the program leads to it.
	ConfidenceProven = "proven"
	// ConfidenceLikely: the defect also depends on the assumptions that
	// the finding lists.
	ConfidenceLikely = "likely"
	// ConfidenceUnsupported: the finding needs evidence from the whole program, and
	// the program does not give it. The code is often correct.
	ConfidenceUnsupported = "unsupported"
)

// Consequences of a defect, the most severe first.
const (
	ConsequenceCrash         = "crash"         // a panic or a fatal error can stop the program
	ConsequenceDeadlock      = "deadlock"      // goroutines can wait forever
	ConsequenceCorruption    = "corruption"    // memory can have an invalid or mixed value
	ConsequenceVulnerability = "vulnerability" // a client can read, change, or do something without permission
	ConsequenceWrong         = "wrong-result"  // code can use an old value, lose an update, or skip a step
	ConsequenceLeak          = "leak"          // the program keeps memory, connections, or goroutines
)

// Consequences lists the consequences, the most severe first.
var Consequences = []string{ConsequenceCrash, ConsequenceDeadlock, ConsequenceCorruption, ConsequenceVulnerability, ConsequenceWrong, ConsequenceLeak}

// Exposures tell which code of the package leads to a defect.
const (
	ExposureRequest    = "request-handler" // a handler of HTTP or gRPC requests
	ExposureBackground = "background"      // a goroutine
	ExposureStartup    = "startup"         // an init function
	ExposureCommand    = "command"         // the main function
	ExposureTest       = "test"            // only test code
	ExposureLibrary    = "library"         // code that other packages call
)

// Impact tells how sure a finding is and what it means for the program.
type Impact struct {
	Confidence string `json:"confidence,omitempty"`
	// Assumptions lists what gotcha could not see in the code. A finding
	// with an assumption has ConfidenceLikely.
	Assumptions []string `json:"assumptions,omitempty"`
	Consequence string   `json:"consequence,omitempty"`
	Exposure    string   `json:"exposure,omitempty"`
	// Trigger tells in one sentence what must occur for the defect to show.
	Trigger string `json:"trigger,omitempty"`
}

// Assume adds a condition that the analysis could not prove.
func (i *Impact) Assume(what string) {
	if !slices.Contains(i.Assumptions, what) {
		i.Assumptions = append(i.Assumptions, what)
	}
	i.Confidence = ConfidenceLikely
}

// Prove removes the assumption that the accesses of the finding are
// concurrent, because the analysis found code that makes them so.
func (i *Impact) Prove(trigger string) {
	i.Assumptions = slices.DeleteFunc(slices.Clone(i.Assumptions), func(a string) bool {
		return a == assumesConcurrent || a == assumesReaders
	})
	i.Trigger = trigger
	if len(i.Assumptions) == 0 {
		i.Assumptions, i.Confidence = nil, ConfidenceProven
	}
}

// RaceConsequence returns what two accesses to a variable of type t can do
// if no lock orders them. A value of more than one machine word can be a mix
// of two values.
func RaceConsequence(t types.Type) string {
	switch u := t.Underlying().(type) {
	case *types.Slice, *types.Interface, *types.Struct, *types.Array:
		return ConsequenceCorruption
	case *types.Basic:
		if u.Info()&(types.IsString|types.IsComplex) != 0 {
			return ConsequenceCorruption
		}
	}
	return ConsequenceWrong
}

// ReadConsequence returns what a read can do if it has no order with a write
// to the same variable. Code that uses only the length of a value does not
// use a mixed value.
func ReadConsequence(load *ssa.UnOp) string {
	if refs := load.Referrers(); refs != nil && !slices.ContainsFunc(*refs, func(ref ssa.Instruction) bool { return !usesLength(ref) }) {
		return ConsequenceWrong
	}
	return RaceConsequence(load.Type())
}

func usesLength(instr ssa.Instruction) bool {
	if call, ok := instr.(*ssa.Call); ok {
		b, ok := call.Call.Value.(*ssa.Builtin)
		return ok && (b.Name() == "len" || b.Name() == "cap")
	}
	_, debug := instr.(*ssa.DebugRef)
	return debug
}

// Worse returns the more severe of two consequences. An empty consequence
// is the least severe.
func Worse(a, b string) string {
	if b == "" || a != "" && slices.Index(Consequences, a) <= slices.Index(Consequences, b) {
		return a
	}
	return b
}

// effect describes the consequence and the exposure in one phrase, such as
// "crash in a request handler".
func (i Impact) effect() string {
	where := map[string]string{
		ExposureRequest:    " in a request handler",
		ExposureBackground: " in a background goroutine",
		ExposureStartup:    " at startup",
		ExposureCommand:    " in the command",
		ExposureTest:       " in test code",
		ExposureLibrary:    " in library code",
	}[i.Exposure]
	return strings.ReplaceAll(i.Consequence, "-", " ") + where
}

// impactOf returns the impact of a new finding of a rule. The positions are
// those of the finding and of its evidence.
func impactOf(pass *analysis.Pass, rule string, positions []token.Pos) Impact {
	info, _ := LookupRule(rule)
	i := info.Impact()
	i.Exposure = exposure(pass, positions)
	return i
}

// exposure returns the most exposed code of the package that leads to one of
// the positions. It follows the references between the functions of the
// package. It does not see the code of other packages.
func exposure(pass *analysis.Pass, positions []token.Pos) string {
	if len(pass.Files) == 0 || pass.TypesInfo == nil {
		return ""
	}
	if isTestCode(pass, positions[0]) {
		return ExposureTest
	}
	g := newCodeGraph(pass)
	var work []ast.Node
	seen := make(map[ast.Node]bool)
	// own holds the function literals that contain the evidence. A go
	// statement in the defective code does not tell where that code runs.
	own := make(map[ast.Node]bool)
	visit := func(n ast.Node) {
		if n != nil && !seen[n] {
			seen[n] = true
			work = append(work, n)
		}
	}
	for _, pos := range positions {
		n := g.enclosing(pos)
		if _, lit := n.(*ast.FuncLit); lit {
			own[n] = true
		}
		visit(n)
	}
	found := make(map[string]bool)
	for len(work) > 0 {
		n := work[0]
		work = work[1:]
		if e := g.entry(n); e != "" && !(e == ExposureBackground && own[n]) {
			found[e] = true
		}
		for _, user := range g.users[n] {
			visit(user)
		}
	}
	for _, e := range []string{ExposureRequest, ExposureBackground, ExposureCommand, ExposureStartup} {
		if found[e] {
			return e
		}
	}
	return ExposureLibrary
}

// isTestCode reports whether a file is a test, or a helper of tests.
func isTestCode(pass *analysis.Pass, pos token.Pos) bool {
	for _, file := range pass.Files {
		if pos < file.FileStart || file.FileEnd < pos {
			continue
		}
		if strings.HasSuffix(pass.Fset.Position(file.FileStart).Filename, "_test.go") {
			return true
		}
		return slices.ContainsFunc(file.Imports, func(i *ast.ImportSpec) bool { return i.Path.Value == `"testing"` })
	}
	return false
}

// codeGraph holds which functions of a package refer to which others. Its
// nodes are *ast.FuncDecl and *ast.FuncLit.
type codeGraph struct {
	pass  *analysis.Pass
	nodes []ast.Node
	// users holds, for each function, the functions that refer to it. For a
	// function literal, that is the function around it.
	users map[ast.Node][]ast.Node
	async map[ast.Node]bool // a go statement starts the function
}

func newCodeGraph(pass *analysis.Pass) *codeGraph {
	g := &codeGraph{pass: pass, users: make(map[ast.Node][]ast.Node), async: make(map[ast.Node]bool)}
	decls := make(map[types.Object]ast.Node)
	for _, file := range pass.Files {
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok {
				decls[pass.TypesInfo.Defs[fn.Name]] = fn
			}
		}
	}
	target := func(e ast.Expr) ast.Node {
		switch x := ast.Unparen(e).(type) {
		case *ast.FuncLit:
			return x
		case *ast.Ident:
			return decls[pass.TypesInfo.Uses[x]]
		case *ast.SelectorExpr:
			return decls[pass.TypesInfo.Uses[x.Sel]]
		}
		return nil
	}
	for _, file := range pass.Files {
		var stack []ast.Node // the functions around the current node
		var parents []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				last := parents[len(parents)-1]
				parents = parents[:len(parents)-1]
				if len(stack) > 0 && stack[len(stack)-1] == last {
					stack = stack[:len(stack)-1]
				}
				return true
			}
			parents = append(parents, n)
			var outer ast.Node
			if len(stack) > 0 {
				outer = stack[len(stack)-1]
			}
			switch x := n.(type) {
			case *ast.FuncDecl, *ast.FuncLit:
				g.nodes = append(g.nodes, n)
				if outer != nil {
					g.users[n] = append(g.users[n], outer)
				}
				stack = append(stack, n)
			case *ast.GoStmt:
				if fn := target(x.Call.Fun); fn != nil {
					g.async[fn] = true
				}
			case *ast.Ident:
				if fn := decls[pass.TypesInfo.Uses[x]]; fn != nil && outer != nil {
					g.users[fn] = append(g.users[fn], outer)
				}
			}
			return true
		})
	}
	return g
}

// enclosing returns the innermost function around pos, or nil.
func (g *codeGraph) enclosing(pos token.Pos) ast.Node {
	var best ast.Node
	for _, n := range g.nodes {
		if n.Pos() <= pos && pos < n.End() && (best == nil || best.Pos() <= n.Pos()) {
			best = n
		}
	}
	return best
}

// entry returns the exposure of a function that starts by itself, or "".
func (g *codeGraph) entry(n ast.Node) string {
	var typ *ast.FuncType
	switch x := n.(type) {
	case *ast.FuncLit:
		typ = x.Type
	case *ast.FuncDecl:
		typ = x.Type
		if x.Recv == nil && x.Name.Name == "main" && g.pass.Pkg.Name() == "main" {
			return ExposureCommand
		}
		if x.Recv == nil && x.Name.Name == "init" {
			return ExposureStartup
		}
	}
	if decl, ok := n.(*ast.FuncDecl); g.isHandler(typ) || ok && g.isRPC(decl) {
		return ExposureRequest
	}
	if g.async[n] {
		return ExposureBackground
	}
	return ""
}

// requestTypes are the types that a server makes only for a request. A function with such a
// parameter runs in a request.
var requestTypes = []string{
	"*github.com/gin-gonic/gin.Context",
	"github.com/labstack/echo.Context",
	"github.com/labstack/echo/v4.Context",
	"*github.com/labstack/echo/v5.Context",
	"*github.com/gofiber/fiber.Ctx",
	"*github.com/gofiber/fiber/v2.Ctx",
	"github.com/gofiber/fiber/v3.Ctx",
	"*github.com/valyala/fasthttp.RequestCtx",
	// The interceptors of gRPC.
	"*google.golang.org/grpc.UnaryServerInfo",
	"*google.golang.org/grpc.StreamServerInfo",
}

// isHandler reports whether a function has the parameters of an http.HandlerFunc, or a
// parameter with one of the requestTypes.
func (g *codeGraph) isHandler(typ *ast.FuncType) bool {
	var params []types.Type
	for _, field := range typ.Params.List {
		for range max(len(field.Names), 1) {
			params = append(params, g.pass.TypesInfo.TypeOf(field.Type))
		}
	}
	if len(params) == 2 && engine.TypeIs(params[0], "net/http.ResponseWriter") && engine.TypeIs(params[1], "*net/http.Request") {
		return true
	}
	return slices.ContainsFunc(params, func(t types.Type) bool {
		return slices.ContainsFunc(requestTypes, func(name string) bool { return engine.TypeIs(t, name) })
	})
}

// isRPC reports whether a method implements a call of a gRPC service. The parameters do not
// tell this, because many other methods have a context and a pointer. But the type of a server
// embeds a generated type, such as pb.UnimplementedStoreServer, that has the same method.
func (g *codeGraph) isRPC(decl *ast.FuncDecl) bool {
	method, ok := g.pass.TypesInfo.Defs[decl.Name].(*types.Func)
	if !ok || !method.Exported() || method.Signature().Recv() == nil {
		return false
	}
	t := method.Signature().Recv().Type()
	if ptr, ok := t.(*types.Pointer); ok {
		t = ptr.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for f := range st.Fields() {
		if f.Embedded() && strings.HasPrefix(f.Name(), "Unimplemented") && strings.HasSuffix(f.Name(), "Server") {
			if m, _, _ := types.LookupFieldOrMethod(f.Type(), true, method.Pkg(), method.Name()); m != nil {
				return true
			}
		}
	}
	return false
}
