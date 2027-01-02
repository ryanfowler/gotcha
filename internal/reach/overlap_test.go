package reach

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// TestSettle checks what happens to a finding with and without the evidence that it needs.
func TestSettle(t *testing.T) {
	// Two handlers of one server. Only read and write run in requests.
	p := Join([]*Summary{{
		Package: "p",
		Entries: []entry{
			{Func: "p.read", Frame: []root{{Type: "p.S", Of: "p.main#s"}}, In: "p.main"},
			{Func: "p.write", Frame: []root{{Type: "p.S", Of: "p.main#s"}}, In: "p.main"},
		},
		Calls: []call{{Caller: "p.main", Callee: "p.change", Async: true, Frame: []root{{Type: "p.S"}}}},
	}})
	access := func(fn string) claim.Access { return claim.Access{Place: claim.Place{Func: fn}} }
	finding := func(symbol string, line int, c *claim.Claim) claim.Finding {
		return claim.Of(report.Finding{Rule: report.RuleProtectedData, Package: "p", Symbol: symbol, Line: line,
			Impact: report.Impact{Confidence: report.ConfidenceLikely}}, c)
	}
	proven := func(needs claim.Evidence) *claim.Claim {
		return &claim.Claim{Use: access("p.read"), Changes: []claim.Access{access("p.write")}, Needs: needs}
	}
	open := func(needs claim.Evidence) *claim.Claim {
		return &claim.Claim{Use: access("p.other"), Changes: []claim.Access{access("p.write")}, Needs: needs}
	}
	// The program shows only the types of the objects of these two runs.
	supported := &claim.Claim{Use: access("p.read"), Changes: []claim.Access{access("p.change")}, Needs: claim.Support}
	repeats := finding("a", 1, nil)
	repeats.Repeats = "p.other"
	again := finding("b", 1, nil)
	again.Repeats = "p.read"
	fixable := finding("a", 1, open(claim.Support))
	fixable.Fixes = []report.SuggestedFix{{Message: "use the lock"}}
	guessed := finding("a", 1, supported)
	guessed.Guess("a")
	for _, tc := range []struct {
		name     string
		findings []claim.Finding
		want     []string // the confidence of each result
	}{
		{"no claim", []claim.Finding{finding("a", 1, nil)}, []string{report.ConfidenceLikely}},
		{"no need", []claim.Finding{finding("a", 1, open(claim.None))}, []string{report.ConfidenceLikely}},
		{"proof", []claim.Finding{finding("a", 1, proven(claim.Proof))}, []string{report.ConfidenceProven}},
		{"no proof", []claim.Finding{finding("a", 1, open(claim.Proof))}, []string{report.ConfidenceUnsupported}},
		{"nothing to support", []claim.Finding{finding("a", 1, claim.NeedSupport(nil))}, []string{report.ConfidenceUnsupported}},
		{"no repeated runs", []claim.Finding{repeats}, []string{report.ConfidenceUnsupported}},
		{"two places in one function", []claim.Finding{finding("a", 1, open(claim.Support)), finding("a", 2, open(claim.Support))}, []string{report.ConfidenceUnsupported}},
		{"a fix", []claim.Finding{fixable}, []string{report.ConfidenceUnsupported}},
		{"repeated runs at the place", []claim.Finding{finding("a", 1, open(claim.Support)), again}, []string{report.ConfidenceLikely}},
		{"a better finding at the place", []claim.Finding{finding("a", 1, open(claim.Support)), finding("b", 1, nil)}, []string{report.ConfidenceLikely}},
		{"a proven finding after a supported one", []claim.Finding{finding("a", 1, supported), finding("a", 2, proven(claim.Support))}, []string{report.ConfidenceProven}},
		{"a guess", []claim.Finding{guessed}, []string{report.ConfidenceUnsupported}},
		{"a guess before a supported finding", []claim.Finding{guessed, finding("a", 2, supported)}, []string{report.ConfidenceLikely}},
		{"a supported finding", []claim.Finding{finding("a", 1, supported)}, []string{report.ConfidenceLikely}},
		{"a better finding in the function", []claim.Finding{finding("a", 1, open(claim.Support)), finding("a", 2, proven(claim.Support))}, []string{report.ConfidenceProven}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := p.Settle(tc.findings)
			if len(got) != len(tc.want) {
				t.Fatalf("%d findings, want %d", len(got), len(tc.want))
			}
			for i, f := range got {
				if f.Confidence == report.ConfidenceUnsupported && len(f.Fixes) > 0 {
					t.Error("an unsupported finding has an automatic fix")
				}
				if f.Confidence != tc.want[i] {
					t.Errorf("confidence %q, want %q", f.Confidence, tc.want[i])
				}
			}
		})
	}
}

// TestElementAssumption checks that support for two runs that use an element of a map tells that they possibly use different elements.
func TestElementAssumption(t *testing.T) {
	p := Join([]*Summary{{
		Package: "p",
		Entries: []entry{
			{Func: "p.read", Frame: []root{{Type: "p.S"}}, In: "p.main"},
			{Func: "p.write", Frame: []root{{Type: "p.S"}}, In: "p.main"},
		},
	}})
	access := func(fn, path string) claim.Access {
		return claim.Access{Place: claim.Place{Func: fn, Object: claim.Object{Path: path}}}
	}
	atomic := func(a claim.Access) claim.Access { a.Atomic = true; return a }
	const element = "items" + claim.Element
	for _, tc := range []struct {
		name        string
		use, change claim.Access
		want        bool
	}{
		{"two requests", access("p.read", element), access("p.write", element), true},
		{"two requests with one object", access("p.read", "item"), access("p.write", "item"), false},
		{"an atomic change in an unknown run", access("p.read", element), atomic(access("p.unknown", "")), true},
		{"an atomic change of one object in an unknown run", access("p.read", "item"), atomic(access("p.unknown", "")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := claim.Of(report.Finding{Rule: report.RuleProtectedData, Package: "p", Impact: report.Impact{Confidence: report.ConfidenceLikely}},
				&claim.Claim{Use: tc.use, Changes: []claim.Access{tc.change}, Needs: claim.Support})
			got := p.Settle([]claim.Finding{f})
			if len(got) != 1 || got[0].Confidence != report.ConfidenceLikely || slices.Contains(got[0].Assumptions, claim.SameElement.String()) != tc.want {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

// TestOpenConditions checks that a condition which the program does not show becomes an assumption, and
// that it replaces the one of the rule.
func TestOpenConditions(t *testing.T) {
	shared, other := []root{{Type: "p.S", Of: "p.main#s"}}, []root{{Type: "p.S", Of: "p.main#other"}}
	p := Join([]*Summary{{
		Package: "p",
		Entries: []entry{
			{Func: "p.read", Frame: shared, In: "p.main"},
			{Func: "p.write", Frame: shared, In: "p.main"},
			{Func: "p.locked", Frame: shared, In: "p.main", Locked: true},
			{Func: "p.waiter", Frame: shared, In: "p.main"},
			{Func: "p.loop", Frame: shared, In: "p.main", Loop: true},
			{Func: "p.elsewhere", Frame: other, In: "p.main"},
		},
		Calls: []call{
			{Caller: "p.waiter", Callee: "p.guarded", Args: []callArg{{Set: true}}, After: engine.Waits},
			{Caller: "p.read", Callee: "p.underA", Args: []callArg{{Set: true}}, Locked: true, Holds: claim.NamedLocks("p.a")},
			{Caller: "p.write", Callee: "p.underAB", Args: []callArg{{Set: true}}, Locked: true, Holds: claim.NamedLocks("p.a", "p.b")},
			{Caller: "p.write", Callee: "p.underB", Args: []callArg{{Set: true}}, Locked: true, Holds: claim.NamedLocks("p.b")},
			{Caller: "p.write", Callee: "p.underSome", Args: []callArg{{Set: true}}, Locked: true},
		},
	}})
	holding := func(a claim.Access, locks claim.Locks) claim.Access { a.Locks = locks; return a }
	access := func(fn, path string, after engine.Wait) claim.Access {
		return claim.Access{Place: claim.Place{Func: fn, Object: claim.Object{Path: path}}, After: after}
	}
	for _, tc := range []struct {
		name    string
		use     claim.Access
		changes []claim.Access
		open    []string // a part of each assumption
		runs    string
	}{
		{"all shown", access("p.read", "n", 0), []claim.Access{access("p.write", "n", 0)}, nil, "p.write"},
		{"an element", access("p.read", "[*]", 0), []claim.Access{access("p.write", "[*]", 0)}, []string{"same element"}, "p.write"},
		{"a caller with a lock", access("p.locked", "n", 0), []claim.Access{access("p.write", "n", 0)}, []string{"holds a lock"}, "p.write"},
		{"callers with different locks", holding(access("p.underA", "n", 0), claim.NoLocks), []claim.Access{holding(access("p.underB", "n", 0), claim.NoLocks)}, nil, "p.write"},
		{"the use has the lock of the other caller", holding(access("p.read", "n", 0), claim.NamedLocks("p.b")), []claim.Access{holding(access("p.underB", "n", 0), claim.NoLocks)}, []string{"holds a lock"}, "p.write"},
		{"the use has a different lock", holding(access("p.read", "n", 0), claim.NamedLocks("p.a")), []claim.Access{holding(access("p.underB", "n", 0), claim.NoLocks)}, nil, "p.write"},
		{"callers with a common lock", access("p.underA", "n", 0), []claim.Access{holding(access("p.underAB", "n", 0), claim.NoLocks)}, []string{"holds a lock"}, "p.write"},
		{"a caller with a lock without a name", access("p.underA", "n", 0), []claim.Access{holding(access("p.underSome", "n", 0), claim.NoLocks)}, []string{"holds a lock"}, "p.write"},
		{"the change has a different lock", access("p.underA", "n", 0), []claim.Access{holding(access("p.write", "n", 0), claim.NamedLocks("p.b"))}, nil, "p.write"},
		{"the change has the lock of the caller", access("p.underA", "n", 0), []claim.Access{holding(access("p.write", "n", 0), claim.NamedLocks("p.a"))}, []string{"holds a lock"}, "p.write"},
		{"a caller that waits", access("p.guarded", "n", 0), []claim.Access{access("p.write", "n", 0)}, []string{"in an order"}, "p.write"},
		{"a wait before the use", access("p.read", "n", engine.MayWait), []claim.Access{access("p.write", "n", 0)}, []string{"in an order"}, "p.write"},
		{"a wait before the change", access("p.read", "n", 0), []claim.Access{access("p.write", "n", engine.Waits)}, []string{"in an order"}, "p.write"},
		{"two conditions", access("p.locked", "[*]", 0), []claim.Access{access("p.write", "[*]", 0)}, []string{"same element", "holds a lock"}, "p.write"},
		{"the best of two changes", access("p.read", "n", 0), []claim.Access{access("p.write", "n", engine.Waits), access("p.loop", "n", 0)}, nil, "p.loop"},
		{"two requests before a goroutine", access("p.read", "n", 0), []claim.Access{access("p.loop", "n", 0), access("p.write", "n", 0)}, nil, "p.write"},
		{"another object of the type", access("p.read", "n", 0), []claim.Access{access("p.elsewhere", "n", 0)}, []string{"the program can make more"}, "p.elsewhere"},
		{"an object without a doubt", access("p.read", "n", 0), []claim.Access{access("p.elsewhere", "n", 0), access("p.write", "n", 0)}, nil, "p.write"},
		{"another field", access("p.read", "n", 0), []claim.Access{access("p.write", "m", 0)}, []string{"Another goroutine uses"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule, _ := report.LookupRule(report.RuleUnlockedFieldAccess)
			f := claim.Of(report.Finding{Rule: rule.ID, Package: "p", Impact: rule.Impact()}, &claim.Claim{Use: tc.use, Changes: tc.changes})
			got := p.Settle([]claim.Finding{f})
			if len(got) != 1 || (got[0].Confidence == report.ConfidenceProven) != (len(tc.open) == 0) ||
				!strings.Contains(got[0].Trigger, tc.runs) || len(got[0].Assumptions) != len(tc.open) {
				t.Fatalf("got %+v", got)
			}
			for i, part := range tc.open {
				if !strings.Contains(got[0].Assumptions[i], part) {
					t.Errorf("assumption %q, want one about %q", got[0].Assumptions[i], part)
				}
			}
		})
	}
}

// TestQuestions checks which doubts the search for two runs asks about: those on the ways to both accesses, also on other ways than the one
// that it found.
func TestQuestions(t *testing.T) {
	shared, object := []root{{Type: "p.S", Of: "p.main#s"}}, []callArg{{Set: true}}
	summaries := []*Summary{{
		Package: "p",
		Entries: []entry{
			{Func: "p.read", Frame: shared, In: "p.main"},
			{Func: "p.write", Frame: shared, In: "p.main"},
			{Func: "p.other", Frame: shared, In: "p.main"},
		},
		Calls: []call{
			{Caller: "p.read", Callee: "p.use", Args: object, Doubt: "to use", Open: true},
			{Caller: "p.write", Callee: "p.change", Args: object, Doubt: "to change", Open: true},
			{Caller: "p.other", Callee: "p.change", Args: object, Doubt: "decided"},
			{Caller: "p.other", Callee: "p.read", Args: object, Doubt: "to read", Open: true},
			{Caller: "p.other", Callee: "p.unrelated", Args: object, Doubt: "to unrelated", Open: true},
		},
	}}
	settle := func(p *Program, use, change string) []report.Finding {
		access := func(fn string) claim.Access { return claim.Access{Place: claim.Place{Func: fn}} }
		rule, _ := report.LookupRule(report.RuleUnlockedFieldAccess)
		return p.Settle([]claim.Finding{claim.Of(report.Finding{Rule: rule.ID, Package: "p", Impact: rule.Impact()},
			&claim.Claim{Use: access(use), Changes: []claim.Access{access(change)}})})
	}

	p := Join(summaries)
	p.RecordDoubts()
	got := p.Undecided(summaries, settle(p, "p.use", "p.change"))
	if want := []string{"to change", "to read", "to use"}; !slices.Equal(sorted(got), want) {
		t.Errorf("Undecided = %q, want %q", sorted(got), want)
	}

	// The two requests need no assumption, but Examine also asks about the other way to p.read.
	p = Join(summaries)
	p.questions = &questions{all: make(map[askedAccess]bool)}
	settle(p, "p.read", "p.write")
	if got := p.askRecorded(nil); !got["to read"] || got["to unrelated"] {
		t.Errorf("askRecorded = %q, want the doubt to read, and not the one to unrelated", sorted(got))
	}
}

// TestGap checks that a finding without a proof tells the first missing part of the proof.
func TestGap(t *testing.T) {
	shared := []root{{Type: "p.S", Of: "p.main#s"}}
	p := Join([]*Summary{{
		Package: "p",
		Entries: []entry{
			{Func: "p.read", Frame: shared, In: "p.main"},
			{Func: "p.write", Frame: shared, In: "p.main"},
			{Func: "p.client", Frame: []root{{Type: "p.Client"}}, In: "p.main"},
			{Func: "p.first", Frame: shared, In: "p.main", Loop: true},
			{Func: "p.second", Frame: shared, In: "p.other", Loop: true},
			{Func: "p.locked", Frame: shared, In: "p.main", Locked: true},
			{Func: "p.both", Frame: shared, In: "p.main"},
			{Func: "p.both", Frame: shared, In: "p.other", Loop: true},
		},
		// The program shows only the type of the object that change gets.
		Calls: []call{
			{Caller: "p.main", Callee: "p.change", Async: true, Frame: []root{{Type: "p.S"}}},
			{Caller: "p.change", Callee: "p.change$1", Same: true, Kept: true}, // no code calls the literal
			{Caller: "p.change", Callee: "p.part", Args: []callArg{{Object: claim.Object{Param: 0}, Set: true}}},
			{Caller: "p.read", Callee: "p.unnamed", Args: []callArg{{}}},
		},
	}})
	access := func(fn string) claim.Access { return claim.Access{Place: claim.Place{Func: fn}} }
	pair := func(use string, changes ...string) *claim.Claim {
		c := &claim.Claim{Use: access(use)}
		for _, fn := range changes {
			c.Changes = append(c.Changes, access(fn))
		}
		return c
	}
	order := func(use, first, second, change, changeFirst, changeSecond string) *claim.Claim {
		lock := func(fn, first, second string) claim.Access {
			return claim.Access{Place: claim.Place{Func: fn, Object: claim.Object{Path: first}}, Also: &claim.Object{Path: second}}
		}
		return &claim.Claim{Use: lock(use, first, second), Changes: []claim.Access{lock(change, changeFirst, changeSecond)}}
	}
	for _, tc := range []struct {
		name  string
		claim *claim.Claim
		step  string // the step of the gap, or "" for none
		part  string // a part of the text
	}{
		{"no claim", nil, report.GapName, "cannot name"},
		{"no change", pair("p.read"), report.GapName, "cannot name"},
		{"a proof", pair("p.read", "p.write"), "", ""},
		{"no run of the use", pair("p.unknown", "p.write"), report.GapRun, "runs p.unknown"},
		{"no run of the change", pair("p.read", "p.unknown"), report.GapRun, "runs p.unknown"},
		{"another object", pair("p.read", "p.client"), report.GapObject, "p.read and p.client"},
		{"goroutines of two functions", pair("p.first", "p.second"), report.GapTime, "p.first and p.second"},
		{"a literal that no code calls", pair("p.read", "p.change$1"), report.GapRun, "runs p.change$1"},
		{"a call in a goroutine", pair("p.read", "p.part"), report.GapObject, "p.read and p.part"},
		{"an object without a name", pair("p.unnamed", "p.write"), report.GapObject, "which object p.unnamed gets"},
		{"the nearest change", pair("p.read", "p.unknown", "p.client"), report.GapObject, "p.client"},
		{"an assumption instead", pair("p.locked", "p.write"), "", ""},
		{"a goroutine that ends", pair("p.read", "p.change"), report.GapObject, "p.read and p.change"},
		{"a goroutine that ends, with support", claim.NeedSupport(pair("p.read", "p.change")), report.GapObject, "p.read and p.change"},
		{"other locks", order("p.read", "a", "b", "p.write", "a", "c"), report.GapObject, "the same two locks"},
		{"other locks, and goroutines that do not meet", order("p.first", "a", "b", "p.both", "a", "c"), report.GapObject, "the same two locks"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule, _ := report.LookupRule(report.RuleUnlockedFieldAccess)
			f := claim.Of(report.Finding{Rule: rule.ID, Package: "p", Impact: rule.Impact()}, tc.claim)
			got := p.Settle([]claim.Finding{f})
			if len(got) != 1 {
				t.Fatalf("%d findings, want 1", len(got))
			}
			gap := got[0].Gap
			if gap == nil {
				gap = &report.Gap{}
			}
			if gap.Step != tc.step || !strings.Contains(gap.Detail, tc.part) {
				t.Errorf("gap = %+v, want the step %q with %q", gap, tc.step, tc.part)
			}
		})
	}
	// The assumption of the rule stays if the program only supports the finding. The gap then tells the open condition
	// of the best meeting.
	o := p.overlap(claim.NeedSupport(pair("p.locked", "p.write")))
	if o.gap == nil || o.gap.Step != report.GapCondition || !strings.Contains(o.gap.Detail, "holds a lock") {
		t.Errorf("gap = %+v, want an open condition", o.gap)
	}
}

// TestShown checks that nothing is shown by default, and that each condition has a text.
func TestShown(t *testing.T) {
	var shown claim.Shown
	if open := shown.Open(); len(open) != len(shown) || shown.Doubts() != len(shown) || slices.Contains(open, "") {
		t.Errorf("open conditions = %q", open)
	}
}

// TestDeadlock checks what a program must show for a proof of a deadlock.
func TestDeadlock(t *testing.T) {
	s := func(of string) []root { return []root{{Type: "p.S", Of: of}} }
	p := Join([]*Summary{{
		Package: "p",
		Entries: []entry{
			{Func: "p.ab", Frame: s("s"), In: "p.main"},
			{Func: "p.ba", Frame: s("s"), In: "p.main"},
			{Func: "p.other", Frame: s("t"), In: "p.main"},
			{Func: "p.locked", Frame: s("s"), In: "p.main", Locked: true},
		},
	}})
	order := func(fn, first, second string, after engine.Wait) claim.Access {
		object := func(name string) claim.Object {
			if strings.HasPrefix(name, "var ") {
				return claim.Object{Global: name[len("var "):]}
			}
			return claim.Object{Path: name}
		}
		also := object(second)
		return claim.Access{Place: claim.Place{Func: fn, Object: object(first)}, Also: &also, After: after}
	}
	for _, tc := range []struct {
		name        string
		use, change claim.Access
		open        []string // a part of each assumption; none for a proof
	}{
		{"one object", order("p.ba", "a", "b", 0), order("p.ab", "a", "b", 0), nil},
		{"a global lock", order("p.ba", "a", "var p.mu", 0), order("p.ab", "a", "var p.mu", 0), nil},
		{"two global locks", order("p.ba", "var p.a", "var p.mu", 0), order("p.other", "var p.a", "var p.mu", 0), nil},
		{"another second lock", order("p.ba", "a", "b", 0), order("p.ab", "a", "c", 0), []string{"at the same time, for the same two locks"}},
		{"another object", order("p.ba", "a", "b", 0), order("p.other", "a", "b", 0), []string{"start with the same object"}},
		{"an element", order("p.ba", "a", "m.[*]", 0), order("p.ab", "a", "m.[*]", 0), []string{"same element"}},
		{"a lock of the first caller", order("p.locked", "a", "b", 0), order("p.ab", "a", "b", 0), []string{"holds a lock"}},
		{"a lock of the second caller", order("p.ba", "a", "b", 0), order("p.locked", "a", "b", 0), []string{"holds a lock"}},
		{"a wait", order("p.ba", "a", "b", 0), order("p.ab", "a", "b", engine.MayWait), []string{"in an order"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule, _ := report.LookupRule(report.RuleLockOrder)
			f := claim.Of(report.Finding{Rule: rule.ID, Package: "p", Impact: rule.Impact()}, &claim.Claim{Use: tc.use, Changes: []claim.Access{tc.change}})
			got := p.Settle([]claim.Finding{f})
			if len(got) != 1 || (got[0].Confidence == report.ConfidenceProven) != (len(tc.open) == 0) || len(got[0].Assumptions) != len(tc.open) {
				t.Fatalf("got %+v", got)
			}
			for i, part := range tc.open {
				if !strings.Contains(got[0].Assumptions[i], part) {
					t.Errorf("assumption %q, want one about %q", got[0].Assumptions[i], part)
				}
			}
			if len(tc.open) == 0 && !strings.Contains(got[0].Trigger, "runs the opposite lock order") {
				t.Errorf("trigger = %q", got[0].Trigger)
			}
		})
	}
}

func TestProtectedDataPrivateSuppressed(t *testing.T) {
	p := Join([]*Summary{{
		Package: "p",
		Calls: []call{
			{Caller: "p.New", Callee: "p.initField", New: []int{0}},
		},
	}})
	c := &claim.Claim{
		Use:     claim.Access{Place: claim.Place{Func: "p.initField"}},
		Changes: []claim.Access{{Place: claim.Place{Func: "p.write"}}},
		Private: &claim.Place{Func: "p.initField"},
	}
	f := claim.Of(report.Finding{
		Rule:    report.RuleProtectedData,
		Package: "p",
		Symbol:  "p.initField:S.x",
		Line:    20,
		Impact:  report.Impact{Confidence: report.ConfidenceLikely},
	}, c)
	if got := p.Settle([]claim.Finding{f}); len(got) != 0 {
		t.Fatalf("got %d findings for private protected-data access, want 0", len(got))
	}
}

func TestPrepareParallel(t *testing.T) {
	calls := make([]call, 0, 2001)
	for i := range 2000 {
		calls = append(calls, call{Caller: "p.fn" + strconv.Itoa(i), Callee: "p.leaf"})
	}
	calls = append(calls, call{Caller: "p.main", Iface: "p.I", Method: "M"})
	s := &Summary{
		Package: "p",
		Command: true,
		Entries: []entry{{Func: "p.handle", In: "p.main"}},
		Calls:   calls,
		Ifaces:  map[string][]string{"p.I": {"M"}},
		Boxed:   map[string]map[string]method{"*p.T": {"M": {Func: "(*p.T).M"}}},
		Refs:    map[string][]string{"p.main": {"p.handle"}, "outside p.handle": {"p.handle"}},
	}
	p := Join([]*Summary{s})
	p.Unread = &Unread{Root: t.TempDir(), Read: map[string]string{}}
	p.Modules = map[string]string{"p": "p"}
	p.prepare()
	if !p.prepared || p.schedule == nil || p.privacy == nil || p.callers == nil || p.running == nil || p.public == nil || p.calledUnread == nil {
		t.Fatalf("prepare did not populate all indexes")
	}
}
