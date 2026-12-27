package reach

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

// gap tells which part of the proof of a claim is missing, or returns nil for a proof. The
// overlap met is the result of meet. If no runs meet, the gap is the one of the change that is
// the nearest to a proof.
func (p *Program) gap(c *claim.Claim, met overlap) *report.Gap {
	switch {
	case met.evidence == claim.Proof:
		return nil
	case met.use.fn != "":
		return &report.Gap{Step: report.GapCondition, Detail: "The program does not show this: " + strings.Join(met.open, " ")}
	}
	var best *report.Gap
	for _, change := range c.Changes {
		if gap := p.missing(c.Use, change); best == nil || report.CompareGaps(gap, best) > 0 {
			best = gap
		}
	}
	return best
}

// missing tells which part of a proof is missing if no two runs meet at the two accesses.
func (p *Program) missing(use, change claim.Access) *report.Gap {
	for _, access := range []claim.Access{use, change} {
		if !p.hasRun(access.Func) {
			return &report.Gap{Step: report.GapRun, Detail: fmt.Sprintf("gotcha knows no request and no goroutine that runs %s.", shortName(access.Func))}
		}
	}
	// arrivals has only the objects that several runs can share. The object of one goroutine is in runs.
	for _, access := range []claim.Access{use, change} {
		if len(p.arrivals(access.Place)) == 0 && !slices.ContainsFunc(p.runs(access.Place, true), func(s starting) bool { return !s.client }) {
			return &report.Gap{Step: report.GapObject, Detail: fmt.Sprintf("gotcha does not know which object %s gets.", shortName(access.Func))}
		}
	}
	met := false
	for range p.meetings(use.Place, change.Place) {
		met = true // these runs have different second locks; see meet
		break
	}
	if !met && p.apart(use, change) {
		return &report.Gap{Step: report.GapTime, Detail: fmt.Sprintf("The known runs of %s and %s cannot be at the same time.", shortName(use.Func), shortName(change.Func))}
	}
	what := "object"
	if use.Also != nil {
		what = "two locks"
	}
	return &report.Gap{Step: report.GapObject, Detail: fmt.Sprintf("gotcha does not know that %s and %s get the same %s.", shortName(use.Func), shortName(change.Func), what)}
}

// hasRun reports whether a request or a goroutine comes to the function fn, with any object. Code that only makes a function literal
// does not call it: this is no run of the literal.
func (p *Program) hasRun(fn string) bool {
	if id, ok := p.syms.lookup(fn); ok && len(p.shared[id]) > 0 {
		return true
	}
	s := p.runners()
	seen, work := map[string]bool{fn: true}, []string{fn}
	for i := 0; i < len(work); i++ {
		at := work[i]
		if len(s.entries[at])+len(s.starters[at]) > 0 {
			return true
		}
		for _, c := range s.callers[at] {
			if !c.Kept && !c.Last && !seen[c.Caller] {
				seen[c.Caller] = true
				work = append(work, c.Caller)
			}
		}
	}
	return false
}

// apart reports whether two runs make the accesses to one object, but not at the same time.
func (p *Program) apart(use, change claim.Access) bool {
	for _, x := range p.arrivals(use.Place) {
		for _, y := range p.arrivals(change.Place) {
			if x.sameObject(y) && !p.together(x, y) {
				return true
			}
		}
	}
	return false
}
