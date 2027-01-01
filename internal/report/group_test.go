package report

import (
	"slices"
	"strings"
	"testing"
)

// lockedWrite returns a finding for a write with only a read lock, at the line.
func lockedWrite(line int, fn, lock, field string) Finding {
	w := &ReadLockWrite{Func: fn, Lock: lock, LockName: "S.mu", Field: field, Why: "reason of " + field}
	return Finding{
		Rule: RuleWriteUnderRLock, Severity: SeverityError, Package: "p", File: "/p/p.go", Line: line, Column: 2,
		Symbol: fn + ":" + field, Message: w.Message(), Title: w.Title(), Write: w,
		Impact: Impact{Confidence: ConfidenceLikely, Consequence: ConsequenceWrong, Trigger: "trigger of " + field},
		Evidence: []EvidenceStep{
			{File: "/p/p.go", Line: 100 + line, Label: "Set writes " + field},
			{File: "/p/p.go", Line: line, Label: "written with only a read lock held", Kind: StepConflict},
		},
	}
}

func TestGroupKeepsPlaces(t *testing.T) {
	other := Finding{Rule: RuleSelfDeadlock, Package: "p", File: "/p/p.go", Line: 2, Message: "other"}
	otherPackage := lockedWrite(1, "Get", "p0.mu", "S.a")
	otherPackage.Package, otherPackage.File = "q", "/q/q.go"
	got := Group(Prepare([]Finding{
		lockedWrite(1, "Get", "p0.mu", "S.a"), other,
		lockedWrite(3, "Get", "p0.mu", "S.b"),
		lockedWrite(4, "Get", "p1.mu", "S.a"), // a different lock
		lockedWrite(5, "Find", "p0.mu", "S.a"),
		otherPackage,
	}))
	var messages []string
	for _, f := range got {
		messages = append(messages, f.Message)
		if f.Write != nil {
			t.Errorf("line %d: the output still has the data for Group", f.Line)
		}
	}
	single := "field S.a is written while holding only a read lock on S.mu (reason of S.a)"
	want := []string{
		"fields S.a and S.b are written while holding only a read lock on S.mu (S.a: reason of S.a)",
		"other", single, single, single,
	}
	if !slices.Equal(messages, want) {
		t.Errorf("messages:\n%s\nwant:\n%s", strings.Join(messages, "\n"), strings.Join(want, "\n"))
	}
	first := Prepare([]Finding{lockedWrite(1, "Get", "p0.mu", "S.a")})[0]
	if f := got[0]; f.ID != first.ID || f.Symbol != first.Symbol || f.Line != 1 {
		t.Errorf("the finding has the identity %s %s at line %d, not that of its first write", f.ID, f.Symbol, f.Line)
	}
}

func TestGroupNames(t *testing.T) {
	for _, tc := range []struct {
		fields []string
		want   string
	}{
		{[]string{"S.a", "S.a"}, "field S.a is written while holding only a read lock on S.mu (reason of S.a)"},
		{[]string{"S.a", "S.b", "S.a", "S.c"}, "fields S.a, S.b, and S.c are written while holding only a read lock on S.mu (S.a: reason of S.a)"},
		{[]string{"S.a", "S.b", "S.c", "S.d"}, "fields S.a, S.b, S.c, and 1 other field are written while holding only a read lock on S.mu (S.a: reason of S.a)"},
		{[]string{"S.a", "S.b", "S.c", "S.d", "S.e"}, "fields S.a, S.b, S.c, and 2 other fields are written while holding only a read lock on S.mu (S.a: reason of S.a)"},
	} {
		var writes []Finding
		for i, field := range tc.fields {
			writes = append(writes, lockedWrite(i+1, "Get", "p0.mu", field))
		}
		got := Group(Prepare(writes))
		if len(got) != 1 || got[0].Message != tc.want {
			t.Errorf("%v: got %+v, want the message %q", tc.fields, got, tc.want)
			continue
		}
		var lines []int
		for i, step := range got[0].Evidence[1:] {
			lines = append(lines, step.Line)
			if want := tc.fields[i] + " is written with only a read lock held"; step.Label != want || step.Kind != StepConflict {
				t.Errorf("%v: step %+v, want the label %q", tc.fields, step, want)
			}
		}
		if len(lines) != len(tc.fields) || !slices.IsSorted(lines) {
			t.Errorf("%v: the evidence has the writes at the lines %v", tc.fields, lines)
		}
	}
}

// The finding explains the write that gives it the confidence, also if this is not the first write.
func TestGroupConfidence(t *testing.T) {
	writes := []Finding{lockedWrite(1, "Get", "p0.mu", "S.a"), lockedWrite(2, "Get", "p0.mu", "S.b"), lockedWrite(3, "Get", "p0.mu", "S.c")}
	writes[0].Assume("something")
	writes[0].Consequence = ConsequenceCorruption
	writes[1].Confidence = ConfidenceProven
	got := Group(Prepare(writes))
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	f := got[0]
	if f.Line != 1 || f.Confidence != ConfidenceProven || f.Trigger != "trigger of S.b" || f.Consequence != ConsequenceWrong || len(f.Assumptions) != 0 {
		t.Errorf("line %d, impact %+v", f.Line, f.Impact)
	}
	if want := "(S.b: reason of S.b; the write of S.b at line 2 is proven, and other writes are less sure)"; !strings.HasSuffix(f.Message, want) {
		t.Errorf("message %q, want the end %q", f.Message, want)
	}
	if f.Evidence[0].Label != "Set writes S.b" {
		t.Errorf("the evidence starts with %+v, not with the reason for S.b", f.Evidence[0])
	}
}

// The exposure changes only the order of the output. It does not select the write that explains a
// combined finding, which the machine formats also contain.
func TestGroupIgnoresExposure(t *testing.T) {
	writes := []Finding{lockedWrite(1, "Get", "p0.mu", "S.a"), lockedWrite(2, "Get", "p0.mu", "S.b")}
	writes[0].Exposure, writes[1].Exposure = ExposureLibrary, ExposureRequest
	got := Group(Prepare(writes))
	if len(got) != 1 || got[0].Trigger != "trigger of S.a" || got[0].Exposure != ExposureLibrary {
		t.Errorf("got %+v, want one finding with the impact of the first write", got)
	}
}

func TestOneAtPlace(t *testing.T) {
	at := func(rule string, line, column int) Finding {
		return Finding{Rule: rule, File: "/p/p.go", Line: line, Column: column}
	}
	findings := []Finding{
		at(RuleGoroutineRace, 1, 1), // the other modules count for nothing
		at(RuleReadableKey, 1, 1),
		at(RuleResourceLeak, 1, 1),
		at(RuleSelfDeadlock, 1, 1),
		at(RuleReadableKey, 1, 2),
		at(RuleReadableKey, 2, 1),
	}
	want := slices.Delete(slices.Clone(findings), 1, 2)
	got := OneAtPlace(findings)
	if !slices.EqualFunc(got, want, func(a, b Finding) bool { return a.Rule == b.Rule && a.Line == b.Line && a.Column == b.Column }) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
