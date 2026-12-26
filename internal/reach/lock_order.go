package reach

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/report"
)

// LockOrderInversions reports cross-package AB/BA lock-order inversions found
// across the summaries of the whole program. Intra-package inversions are left
// to internal/locks (which has full intraprocedural precision).
func (p *Program) LockOrderInversions(rules map[string]bool) []report.Finding {
	if !rules[report.RuleLockOrder] || len(p.lockEdges) < 2 {
		return nil
	}
	type pair struct{ from, to string }
	byPair := make(map[pair][]packageLockEdge)
	for _, e := range p.lockEdges {
		k := pair{e.From, e.To}
		byPair[k] = append(byPair[k], e)
	}
	var pairs []pair
	for k := range byPair {
		slices.SortFunc(byPair[k], compareLockEdges)
		if k.from < k.to && len(byPair[pair{k.to, k.from}]) > 0 {
			pairs = append(pairs, k)
		}
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		return cmp.Or(strings.Compare(a.from, b.from), strings.Compare(a.to, b.to))
	})

	info, _ := report.LookupRule(report.RuleLockOrder)
	var out []report.Finding
	for _, k := range pairs {
		if f, ok := p.crossPackageInversion(info, byPair[k], byPair[pair{k.to, k.from}]); ok {
			out = append(out, f)
		}
	}
	return out
}

func (p *Program) crossPackageInversion(info report.RuleInfo, orders, opposite []packageLockEdge) (report.Finding, bool) {
	for _, a := range orders {
		for _, b := range opposite {
			if a.pkg == b.pkg {
				continue // intra-package pairs are reported by internal/locks
			}
			// Each direction needs at least one exclusive acquisition to block.
			if (!a.ToExcl && !b.FromExcl) || (!b.ToExcl && !a.FromExcl) {
				continue
			}
			if sharesLockGate(a.lockEdge, b.lockEdge) {
				continue
			}
			// Skip inversions where both sites are startup-only and neither is
			// reachable from a request handler or goroutine.
			if p.setupOnly(a.Func) && p.setupOnly(b.Func) {
				continue
			}
			atA := fmt.Sprintf("%s:%d", filepath.Base(a.File), a.Line)
			msg := fmt.Sprintf("lock %s is acquired while holding %s, opposite to the order at %s (%s before %s); this can cause a deadlock",
				b.ToName, b.FromName, atA, a.FromName, a.ToName)
			title := fmt.Sprintf("%s and %s are locked in opposite orders", a.FromName, a.ToName)
			f := report.Finding{
				Rule:     report.RuleLockOrder,
				Severity: info.Severity,
				Message:  msg,
				Title:    title,
				File:     b.File,
				Line:     b.Line,
				Column:   b.Column,
				Package:  b.pkg,
				Symbol:   b.Symbol + ":" + a.FromName + "<->" + a.ToName,
				Func:     b.Func,
				Impact:   info.Impact(),
				Evidence: []report.EvidenceStep{
					{
						File:   a.File,
						Line:   a.Line,
						Column: a.Column,
						Label:  fmt.Sprintf("%s acquired while holding %s", a.ToName, a.FromName),
						Kind:   report.StepConflict,
					},
					{
						File:   b.File,
						Line:   b.Line,
						Column: b.Column,
						Label:  fmt.Sprintf("%s acquired while holding %s", b.ToName, b.FromName),
						Kind:   report.StepConflict,
					},
				},
			}
			f.Exposure = report.ExposureLibrary
			if _, ok := p.requests[b.Func]; ok {
				f.Exposure = report.ExposureRequest
			}
			return f, true
		}
	}
	return report.Finding{}, false
}

// setupOnly reports whether fn is only reached during startup setup and is not
// transitively reachable from any request handler or goroutine.
func (p *Program) setupOnly(fn string) bool {
	if !p.setup[fn] {
		return false
	}
	if p.schedule == nil {
		p.schedule = p.newSchedule()
	}
	seen := map[string]bool{fn: true}
	work := []string{fn}
	for len(work) > 0 {
		cur := work[len(work)-1]
		work = work[:len(work)-1]
		if _, ok := p.requests[cur]; ok || len(p.schedule.starters[cur]) > 0 || len(p.schedule.entries[cur]) > 0 {
			return false
		}
		for _, c := range p.schedule.callers[cur] {
			if !seen[c.Caller] {
				seen[c.Caller] = true
				work = append(work, c.Caller)
			}
		}
	}
	return true
}

func compareLockEdges(a, b packageLockEdge) int {
	return cmp.Or(
		strings.Compare(a.pkg, b.pkg),
		strings.Compare(a.File, b.File),
		cmp.Compare(a.Line, b.Line),
		cmp.Compare(a.Column, b.Column),
		strings.Compare(a.Func, b.Func),
		strings.Compare(a.From, b.From),
		strings.Compare(a.To, b.To),
	)
}

// sharesLockGate reports whether two lock edges share a common gate lock (at
// least one side exclusive) that serializes them, including one edge's held
// lock appearing as a gate of the other.
func sharesLockGate(a, b lockEdge) bool {
	hasGate := func(gates []lockGate, id string, otherExcl bool) bool {
		for _, g := range gates {
			if g.ID == id && (g.Excl || otherExcl) {
				return true
			}
		}
		return false
	}
	if hasGate(a.Gates, b.From, b.FromExcl) || hasGate(b.Gates, a.From, a.FromExcl) {
		return true
	}
	for _, ga := range a.Gates {
		if hasGate(b.Gates, ga.ID, ga.Excl) {
			return true
		}
	}
	return false
}
