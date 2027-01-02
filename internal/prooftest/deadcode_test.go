package prooftest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// lockTwice has a method for a deadlock with itself.
const lockTwice = `
type counter struct {
	mu sync.Mutex
	n  int
}

func (c *counter) Set(n int) { c.n = n }

func (c *counter) inc() {
	c.mu.Lock()
	c.mu.Lock()
	c.n++
}
`

// deadCodeCases have two conditions around a defect. If they exclude each other, no run gets there, and there is no defect.
var deadCodeCases = []pathCase{
	{name: "deadnumbers", code: `
func demo() { (&counter{}).Add(7) }

func (c *counter) Add(n int) {
	if n > 10 {
		if n < 5 {
			c.mu.Lock()
			c.mu.Lock()
		}
	}
}
` + lockTwice},
	{name: "deadreturns", code: `
func demo() { (&counter{}).Add(1) }

func (c *counter) Add(n int) {
	if n != 1 {
		return
	}
	if n != 2 {
		return
	}
	c.mu.Lock()
	c.mu.Lock()
}
` + lockTwice},
	// All the calls of the function are dead code.
	{name: "deadcaller", code: `
func demo() { (&counter{}).Add(1) }

func (c *counter) Add(n int) {
	if n == 1 {
		if n == 2 {
			c.inc()
		}
	}
}
` + lockTwice},
	{name: "deadconstant", code: `
func demo() { (&counter{}).Run() }

func (c *counter) Run() { c.add(3) }

func (c *counter) add(n int) {
	if n > 10 {
		c.mu.Lock()
		c.mu.Lock()
	}
}
` + lockTwice},
	{name: "deadonce", code: `
func demo() { new(table).Fill(7) }

type table struct {
	once sync.Once
	n    int
}

func (t *table) init() { t.once.Do(func() { t.n++ }) }

func (t *table) Fill(n int) {
	if n > 10 {
		if n < 5 {
			t.once.Do(t.init)
		}
	}
}
`},
	{name: "deadgoroutine", code: `
func demo() { Load(context.Background(), 1) }

func Load(ctx context.Context, n int) (int, error) {
	ch := make(chan int)
	go func(n int) {
		if n == 1 {
			if n == 2 {
				ch <- n
			}
		}
	}(n)
	select {
	case v := <-ch:
		return v, nil
	case <-time.After(time.Millisecond):
		return 0, errors.New("no value")
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}
`},
	// gotcha does not know that two reads give the same value: other code can change it at this time.
	{name: "deadfield", rule: report.RuleSelfDeadlock, code: `
func demo() {
	c := &counter{}
	c.Set(1)
	c.Add()
}

func (c *counter) Add() {
	if c.n == 1 {
		if c.n == 2 {
			c.mu.Lock()
			c.mu.Lock()
		}
	}
}
` + lockTwice},
	{name: "deadwrite", rule: report.RuleSelfDeadlock, code: `
func demo() {
	c := &counter{}
	c.Set(1)
	c.Add()
}

func (c *counter) Add() {
	if c.n == 1 {
		c.n = 5
		if c.n == 2 {
			c.mu.Lock()
			c.mu.Lock()
		}
	}
}
` + lockTwice},
	// The code itself changes the value between the two conditions.
	{name: "bothwrite", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() {
	c := &counter{}
	c.Set(1)
	c.Add()
}

func (c *counter) Add() {
	if c.n == 1 {
		c.n = 2
		if c.n == 2 {
			c.mu.Lock()
			c.mu.Lock()
		}
	}
}
` + lockTwice},
	{name: "deadwritetwo", rule: report.RuleSelfDeadlock, code: `
func demo() {
	c := &counter{}
	c.Set(1)
	c.Add()
}

func (c *counter) Add() {
	if c.n == 1 {
		c.n = 2
		c.n = 5
		if c.n == 2 {
			c.mu.Lock()
			c.mu.Lock()
		}
	}
}
` + lockTwice},
	// One value fulfills both conditions.
	{name: "bothnumbers", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { (&counter{}).Add(11) }

func (c *counter) Add(n int) {
	if n > 5 {
		if n > 10 {
			c.mu.Lock()
			c.mu.Lock()
		}
	}
}
` + lockTwice},
	{name: "bothfield", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() {
	c := &counter{}
	c.Set(11)
	c.Add()
}

func (c *counter) Add() {
	if c.n > 5 {
		if c.n > 10 {
			c.mu.Lock()
			c.mu.Lock()
		}
	}
}
` + lockTwice},
	{name: "bothcaller", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { (&counter{}).Add(11) }

func (c *counter) Add(n int) {
	if n > 5 {
		c.add(n)
	}
}

func (c *counter) add(n int) {
	if n > 10 {
		c.mu.Lock()
		c.mu.Lock()
	}
}
` + lockTwice},
	{name: "bothassigned", rule: report.RuleSelfDeadlock, shows: "deadlock", code: `
func demo() { (&counter{}).Add(1) }

func (c *counter) Add(n int) {
	if n == 1 {
		n = 2
		if n == 2 {
			c.mu.Lock()
			c.mu.Lock()
		}
	}
}
` + lockTwice},
}

func TestDeadCode(t *testing.T) {
	t.Parallel()
	checkPaths(t, deadCodeCases)
}

// TestNoProofInDeadCode puts each function of the programs with a proven finding under two conditions that exclude each other. No run gets to
// the defects then. This test is for all rules: a new rule can forget to look at the conditions around a defect.
func TestNoProofInDeadCode(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("the test analyzes many programs")
	}
	for _, tc := range []struct{ name, conditions string }{
		{"variable", "argCount := countArguments(); if argCount == 1 { if argCount == 2 {"},
		// gotcha does not know that two reads give the same value. The finding can thus stay, but it needs an assumption.
		{"field", "if counted.args == 1 { if counted.args == 2 {"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			noProofUnder(t, tc.conditions)
		})
	}
}

func noProofUnder(t *testing.T, conditions string) {
	files := map[string]string{"go.mod": "module example.com/demo\n\ngo 1.25\n"}
	for _, tc := range slices.Concat(pathCases, failureCases, successCases, dataCases, possibleCases, callerCases, conditionalWaitCases, goexitCases,
		helperListCases, lastValueCases, lengthCases, libraryCases, neverRunsCases, noEntryCases, objectInCallCases, ownValueCases, readTextCases, reachedCases, twoObjectCases, variableFuncCases,
		wayCases, withSuccessCases) {
		if tc.isProven() {
			files[tc.name+"/case.go"] = underConditions(t, tc.file(), conditions)
			files[tc.name+"/count.go"] = fmt.Sprintf(`package demo_%s

import "os"

type counts struct{ args int }

var counted = &counts{args: countArguments()}

func countArguments() int { return len(os.Args) }
`, tc.name)
		}
	}
	if len(files) < 700 {
		t.Fatalf("there are only %d files", len(files))
	}
	dir := clitest.WriteModule(t, files)
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=locks,races,leaks,unsafe,protected-data,lock-order-inversion", "./...").Findings {
		if f.Confidence == report.ConfidenceProven {
			t.Errorf("%s:%d: %s is proven in dead code", filepath.Base(filepath.Dir(f.File)), f.Line, f.Rule)
		}
	}
}

// underConditions returns the source file src with the body of each declared function in two blocks. conditions is the start of the blocks.
func underConditions(t *testing.T, src, conditions string) string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "case.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	offset := func(pos token.Pos) int { return fset.Position(pos).Offset }
	var out strings.Builder
	written := 0
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		out.WriteString(src[written : offset(fn.Body.Lbrace)+1])
		out.WriteString(" " + conditions)
		written = offset(fn.Body.Rbrace)
		out.WriteString(src[offset(fn.Body.Lbrace)+1 : written])
		out.WriteString(" } }")
		if fn.Type.Results != nil {
			out.WriteString(`; panic("no run") `)
		}
	}
	return out.String() + src[written:]
}
