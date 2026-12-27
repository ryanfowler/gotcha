package prooftest

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// literalCases call lockN with a variable that a function literal captures. lockN does not release its lock if its argument is 7.
var literalCases = []struct {
	code     string
	canOccur bool
}{
	// The condition around the literal excludes 7.
	{`n := size(); if n != 7 { go func() { lockN(t, n) }() }`, false},
	{`n := size(); if n != 7 { f := func() { lockN(t, n) }; f() }`, false},
	{`n := size(); if n == 7 { return }; run(func() { lockN(t, n) })`, false},
	{`n := size(); if n < 5 { go func() { lockN(t, n) }() }`, false},
	{`n := size(); ok := n != 7; if ok { go func() { lockN(t, n) }() }`, false},
	{`n := size(); if n != 7 { defer func() { lockN(t, n) }() }`, false},
	{`n := size(); n = size(); if n != 7 { go func() { lockN(t, n) }() }`, false},
	{`n := size(); if n != 7 { go func() { run(func() { lockN(t, n) }) }() }`, false},
	{`n := size(); go func() { if n != 7 { run(func() { lockN(t, n) }) } }()`, false},

	// The condition permits 7, or is about a different value.
	{`n := size(); go func() { lockN(t, n) }()`, true},
	{`n := size(); if n == 7 { go func() { lockN(t, n) }() }`, true},
	{`n := size(); if n > 3 { run(func() { lockN(t, n) }) }`, true},
	{`n := size(); if n > 3 { go func() { run(func() { lockN(t, n) }) }() }`, true},
	{`n, m := size(), size(); if m != 7 { go func() { lockN(t, n) }() }`, true},
	{`n := size(); go func() { lockN(t, n) }(); if n != 7 { println() }`, true},
	{`n := size(); go func() { m := size(); if n != 7 { lockN(t, m) } }()`, true},
	{`if t.n != 3 { go func() { lockN(t, t.n) }() }`, true},
}

// TestConditionsAroundLiterals checks that the conditions around a function literal count for the variables that it captures.
func TestConditionsAroundLiterals(t *testing.T) {
	var code strings.Builder
	code.WriteString(`package literal

import (
	"errors"
	"os"
	"sync"
)

type T struct {
	mu sync.Mutex
	n  int
}

func (t *T) Set(n int) { t.n = n }

func size() int { b, _ := os.ReadFile("x"); return len(b) }

func run(f func()) { f() }
`)
	for i, c := range literalCases {
		name := fmt.Sprintf("lock%d", i)
		fmt.Fprintf(&code, `
func Case%d(t *T) { %s }

func %s(t *T, n int) error {
	t.mu.Lock()
	if n == 7 {
		return errors.New("x")
	}
	t.mu.Unlock()
	return nil
}
`, i, strings.ReplaceAll(c.code, "lockN", name), name)
	}
	clitest.Module(t, map[string]string{"literal.go": code.String()})
	confidence := make(map[string]string)
	for _, f := range clitest.JSONReport(t, "./...").Findings {
		if f.Rule == report.RuleMissingUnlock {
			name, _, _ := strings.Cut(f.Symbol, ":")
			confidence[name] = string(f.Confidence)
		}
	}
	for i, c := range literalCases {
		want := string(report.ConfidenceLikely)
		if c.canOccur {
			want = string(report.ConfidenceProven)
		}
		if got := confidence[fmt.Sprintf("lock%d", i)]; got != want {
			t.Errorf("%s: got %q, want %q", c.code, got, want)
		}
	}
}
