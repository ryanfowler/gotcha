package report

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"
)

func TestIgnoreDirectives(t *testing.T) {
	const src = `package p

func f() {
	x := 1 //gotcha:ignore goroutine-race safe by construction
	//gotcha:ignore unlocked-access-outlier, mixed-atomic-access init only
	y := 2
	// Leading doc comment.
	//gotcha:ignore all legacy code
	// trailing comment line in same group
	z := 3
	// not a directive: //gotcha:ignore goroutine-race
	w := 4
	//gotcha:ignore unknown-rule-name
	u := 5
	//gotcha:ignore	goroutine-race	tab separated
	v := 6
	//gotcha:ignore goroutine-race

	a := 7
	//gotcha:ignore goroutine-race
	//gotcha:ignore write-under-rlock
	b := 8
	_, _, _, _, _, _, _, _ = x, y, z, w, u, v, a, b
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "/src/p/p.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var ignores IgnoreSet
	ignores.AddFiles(fset, []*ast.File{file})

	findings := []Finding{
		{File: "/src/p/p.go", Line: 4, Rule: RuleGoroutineRace},    // suppressed by trailing directive
		{File: "/src/p/p.go", Line: 4, Rule: RuleWriteUnderRLock},  // NOT suppressed (wrong rule)
		{File: "/src/p/p.go", Line: 6, Rule: RuleUnlockedOutlier},  // suppressed (comma + space)
		{File: "/src/p/p.go", Line: 6, Rule: RuleMixedAtomic},      // suppressed (comma + space)
		{File: "/src/p/p.go", Line: 6, Rule: RuleGoroutineRace},    // NOT suppressed
		{File: "/src/p/p.go", Line: 10, Rule: RuleSelfDeadlock},    // suppressed by "all" in multi-line group
		{File: "/src/p/p.go", Line: 12, Rule: RuleGoroutineRace},   // NOT suppressed (prose comment)
		{File: "/src/p/p.go", Line: 14, Rule: RuleGoroutineRace},   // NOT suppressed (unknown rule)
		{File: "/src/p/p.go", Line: 16, Rule: RuleGoroutineRace},   // suppressed (tab separator)
		{File: "/src/p/p.go", Line: 19, Rule: RuleGoroutineRace},   // NOT suppressed (blank line after directive)
		{File: "/src/p/p.go", Line: 22, Rule: RuleGoroutineRace},   // suppressed (stacked directives)
		{File: "/src/p/p.go", Line: 22, Rule: RuleWriteUnderRLock}, // suppressed (stacked directives)
	}

	kept := slices.DeleteFunc(findings, func(f Finding) bool { return ignores.Matches(f.File, f.Line, f.Rule) })
	if len(kept) != 5 {
		t.Fatalf("len(kept) = %d, want 5", len(kept))
	}
	wantLines := []int{4, 6, 12, 14, 19}
	for i, want := range wantLines {
		if kept[i].Line != want {
			t.Errorf("kept[%d].Line = %d, want %d", i, kept[i].Line, want)
		}
	}
}

// The lines of a different file that a //line directive names are not lines of code of this one.
func TestIgnoreWithLineDirective(t *testing.T) {
	const src = "package p\n\nfunc f() {\n\t//gotcha:ignore goroutine-race the reason\n\tg()\n\tg() //gotcha:ignore goroutine-race the reason\n\tg()\n}\n\n//line gen.y:4\nfunc g() {}\n"
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "/src/p/p.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var ignores IgnoreSet
	ignores.AddFiles(fset, []*ast.File{file})
	for line, want := range map[int]bool{4: false, 5: true, 6: true, 7: false} {
		if got := ignores.Matches("/src/p/p.go", line, RuleGoroutineRace); got != want {
			t.Errorf("line %d: ignored = %v, want %v", line, got, want)
		}
	}
}
