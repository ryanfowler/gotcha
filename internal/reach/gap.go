package reach

import (
	"fmt"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

// gap tells which part of the proof of a claim is missing. If the claim has more than one
// change, it tells this for the change that is the nearest to a proof.
func (p *Program) gap(c *claim.Claim) *report.Gap {
	if c == nil || c.Use.Func == "" || len(c.Changes) == 0 {
		return &report.Gap{Step: report.GapName, Detail: "The analysis cannot name the object of the two accesses in the whole program."}
	}
	var best *report.Gap
	for _, change := range c.Changes {
		if g := p.gapOf(c.Use, change); best == nil || report.CompareGaps(g, best) > 0 {
			best = g
		}
	}
	return best
}

func (p *Program) gapOf(use, change claim.Access) *report.Gap {
	for _, access := range []claim.Access{use, change} {
		if !p.known(access.Func) {
			return &report.Gap{Step: report.GapRun, Detail: fmt.Sprintf("gotcha knows no request and no goroutine that runs %s.", shortName(access.Func))}
		}
	}
	for m := range p.meetings(use.Place, change.Place) {
		if use.Also == nil || p.sameLocks(m, use, change) {
			return &report.Gap{Step: report.GapCondition, Detail: "The program does not show this: " + strings.Join(p.shown(m, use, change).Open(), " ")}
		}
	}
	for _, x := range p.arrivals(use.Place) {
		for _, y := range p.arrivals(change.Place) {
			if x.sameObject(y) && !together(x, y) {
				return &report.Gap{Step: report.GapTime, Detail: fmt.Sprintf("The known runs of %s and %s cannot be at the same time.", shortName(use.Func), shortName(change.Func))}
			}
		}
	}
	return &report.Gap{Step: report.GapObject, Detail: fmt.Sprintf("gotcha does not know that %s and %s get the same object.", shortName(use.Func), shortName(change.Func))}
}

// known reports whether the program shows a run of the function.
func (p *Program) known(fn string) bool {
	id, ok := p.syms.lookup(fn)
	return ok && len(p.shared[id]) > 0
}
