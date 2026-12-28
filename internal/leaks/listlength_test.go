package leaks_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// Each function has two calls of the next one with the same list. The search for the length of the list must not follow each way through them.
func TestLengthThroughManyCalls(t *testing.T) {
	t.Parallel()
	const levels = 28
	var b strings.Builder
	fmt.Fprintf(&b, `package p

import "os"

func read0(names []string) error {
	f, err := os.Open("data") // want "is not closed if the function returns at p.go:12"
	if err != nil {
		return err
	}
	for _, name := range names {
		if name == os.Args[0] {
			return nil
		}
	}
	return f.Close()
}

func Read(name string) error {
	if name == "" {
		return read%d(nil)
	}
	return read%d([]string{name})
}
`, levels, levels)
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, `
func read%d(names []string) error {
	if len(os.Args) == %d {
		return read%d(names)
	}
	println("level")
	return read%d(names)
}
`, i, i, i-1, i-1)
	}
	runRule(t, report.RuleResourceLeak, b.String())
}
