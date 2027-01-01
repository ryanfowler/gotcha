package report

import (
	"fmt"
	"slices"
	"strings"
)

// ReadLockWrite describes the write of a RuleWriteUnderRLock finding, so that Group can combine
// the writes that need the same correction.
type ReadLockWrite struct {
	Func     string `json:"func"`      // the declared function, unique in its package
	Lock     string `json:"lock"`      // the lock, unique in the function
	LockName string `json:"lock_name"` // the lock for the reader, such as "Store.mu"
	Field    string `json:"field"`     // such as "Store.count"
	Why      string `json:"why"`       // why the field needs the write lock
}

// Message returns the message of a finding with only this write.
func (w *ReadLockWrite) Message() string { return w.message([]string{w.Field}, "") }

// Title returns the title of a finding with only this write.
func (w *ReadLockWrite) Title() string { return w.title([]string{w.Field}) }

// message returns the message of a finding about writes of the fields. w is the write that the
// finding explains, and note tells what is different for the other writes, or is "".
func (w *ReadLockWrite) message(fields []string, note string) string {
	noun, why := "field", w.Why
	if len(fields) > 1 {
		noun, why = "fields", w.Field+": "+w.Why
	}
	return fmt.Sprintf("%s %s written while holding only a read lock on %s (%s%s)", noun, areFields(fields), w.LockName, why, note)
}

func (w *ReadLockWrite) title(fields []string) string {
	return fmt.Sprintf("%s written under a read lock on %s", areFields(fields), w.LockName)
}

// maxNamed is the largest number of fields that a message names.
const maxNamed = 3

// areFields returns the names of the fields and the verb, such as "S.a and S.b are".
func areFields(fields []string) string {
	switch n := len(fields); {
	case n == 1:
		return fields[0] + " is"
	case n == 2:
		return fields[0] + " and " + fields[1] + " are"
	case n == maxNamed:
		return strings.Join(fields[:n-1], ", ") + ", and " + fields[n-1] + " are"
	default:
		return strings.Join(fields[:maxNamed], ", ") + ", and " + Plural(n-maxNamed, "other field") + " are"
	}
}

// Group combines the RuleWriteUnderRLock findings of one function and one lock: one change, to take
// the write lock, corrects all of them. The findings must be the result of Prepare.
//
// The combined finding has the position, the symbol, and the identifier of the first write. Its
// confidence, and the text that explains it, are those of the write with the best evidence. The evidence has
// each write.
//
// Group must come after each step that accepts or selects single findings, such as Baseline.Filter. A
// write that a user accepted then never hides a different one.
func Group(findings []Finding) []Finding {
	type place struct{ pkg, fn, lock string }
	groups := make(map[place][]Finding)
	placeOf := func(f Finding) place { return place{f.Package, f.Write.Func, f.Write.Lock} }
	for _, f := range findings {
		if f.Write != nil {
			groups[placeOf(f)] = append(groups[placeOf(f)], f)
		}
	}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if f.Write != nil {
			at := placeOf(f)
			group := groups[at]
			if group == nil {
				continue // a part of an earlier finding
			}
			groups[at] = nil
			f = combine(group)
		}
		out = append(out, f)
	}
	return out
}

// combine returns one finding for all the writes of a group.
func combine(writes []Finding) Finding {
	f := writes[0]
	f.Write = nil // only Group needs it
	if len(writes) == 1 {
		return f
	}
	best := slices.MinFunc(writes, compareEvidence)
	isStep := func(step EvidenceStep) bool { return step.Kind == StepConflict }
	var fields []string
	var steps []EvidenceStep
	surest := 0 // the number of writes with the best confidence
	for _, w := range writes {
		if !slices.Contains(fields, w.Write.Field) {
			fields = append(fields, w.Write.Field)
		}
		if w.Confidence == best.Confidence {
			surest++
		}
		for _, step := range w.Evidence {
			if isStep(step) {
				step.Label = w.Write.Field + " is " + step.Label
				steps = append(steps, step)
			}
		}
	}
	note := ""
	if surest < len(writes) {
		note = fmt.Sprintf("; the write of %s at line %d is %s, and other writes are less sure", best.Write.Field, best.Line, best.Confidence)
	}
	f.Message, f.Title = best.Write.message(fields, note), best.Write.title(fields)
	f.Impact = best.Impact
	f.Evidence = append(slices.DeleteFunc(slices.Clone(best.Evidence), isStep), steps...)
	return f
}
