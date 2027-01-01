package integration

import (
	"slices"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestUseAfterNotOKIsHidden checks that only --confidence=unsupported shows the use of a value after a failed type assertion, and that this
// does not hide the use of a value after an error, which has the same rule.
func TestUseAfterNotOKIsHidden(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{"main.go": `package main

import (
	"fmt"
	"os"
)

type table struct{ name string }

func main() {
	show(len(os.Args))
	showTable(&table{"a"})
	size(os.Args[1])
}

func show(obj any) {
	t, ok := obj.(*table)
	if !ok {
		fmt.Println("no table", t.name)
		return
	}
	fmt.Println(t.name)
}

// The only caller gives a table, so the assertion cannot fail.
func showTable(obj any) {
	t, ok := obj.(*table)
	if !ok {
		fmt.Println("no table", t.name)
		return
	}
	fmt.Println(t.name)
}

func size(name string) {
	info, err := os.Stat(name)
	if err != nil {
		fmt.Println(err)
	}
	fmt.Println(info.Size())
}
`})
	const assertion, stat = 19, 40 // the lines of the uses
	for _, tc := range []struct {
		flags []string
		want  []int
	}{
		{nil, []int{stat}},
		{[]string{"--enable=use-after-error"}, []int{stat}},
		{[]string{"--enable=all"}, []int{stat}},
		{[]string{"--confidence=unsupported"}, []int{assertion, stat}},
	} {
		var got []int
		for _, f := range clitest.JSONReportIn(t, dir, append(tc.flags, "./...")...).Findings {
			if f.Rule != report.RuleUseAfterError {
				continue
			}
			got = append(got, f.Line)
			if hidden := f.Confidence == report.ConfidenceUnsupported; hidden != (f.Line == assertion) {
				t.Errorf("%v: line %d has the level %s", tc.flags, f.Line, f.Confidence)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%v: got findings on the lines %v, want %v", tc.flags, got, tc.want)
		}
	}
}
