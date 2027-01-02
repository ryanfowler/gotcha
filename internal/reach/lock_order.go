package reach

import (
	"cmp"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

const maxTransitiveLockDepth = 4

// LockOrderInversions reports cross-package AB/BA lock-order inversions found
// across the summaries of the whole program, including transitive cross-package
// lock-acquisition chains and cross-package caller gate suppression.
// Intra-package direct inversions are left to internal/locks (which has full
// intraprocedural precision).
//
// A claim names the two locks of a finding, if the functions have names for them.
func (p *Program) LockOrderInversions(rules map[string]bool) []claim.Finding {
	if !rules[report.RuleLockOrder] || (len(p.lockEdges) == 0 && len(p.lockAcqs) == 0) {
		return nil
	}
	allEdges := make([]packageLockEdge, 0, len(p.lockEdges))
	allEdges = append(allEdges, p.lockEdges...)
	allEdges = append(allEdges, p.transitiveLockEdges()...)
	if len(allEdges) < 2 {
		return nil
	}

	// Propagate caller gate locks onto edges when the full program is known.
	if p.complete {
		gates := p.computeCallerGates()
		for i := range allEdges {
			if cg := gates[allEdges[i].Func]; len(cg) > 0 {
				allEdges[i].Gates = mergeGates(allEdges[i].Gates, cg, allEdges[i].From, allEdges[i].To)
			}
		}
	}

	type pair struct{ from, to string }
	byPair := make(map[pair][]packageLockEdge)
	for _, e := range allEdges {
		k := pair{e.From, e.To}
		byPair[k] = append(byPair[k], e)
	}
	var pairs []pair
	for k := range byPair {
		slices.SortStableFunc(byPair[k], compareLockEdges)
		if k.from < k.to && len(byPair[pair{k.to, k.from}]) > 0 {
			pairs = append(pairs, k)
		}
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		return cmp.Or(strings.Compare(a.from, b.from), strings.Compare(a.to, b.to))
	})

	info, _ := report.LookupRule(report.RuleLockOrder)
	var out []claim.Finding
	for _, k := range pairs {
		if f, ok := p.crossPackageInversion(info, byPair[k], byPair[pair{k.to, k.from}]); ok {
			out = append(out, f)
		}
	}
	return out
}

// transitiveLockEdges composes lock-order edges across inter-package
// synchronous call chains: if caller holds H and calls callee (directly or
// through up to maxTransitiveLockDepth synchronous calls) which acquires L in
// another package, this synthesizes a cross-package edge H -> L.
func (p *Program) transitiveLockEdges() []packageLockEdge {
	if len(p.lockAcqs) == 0 {
		return nil
	}
	callees := make(map[string]bool)
	for _, calls := range p.calls {
		for _, c := range calls {
			if callee, _ := p.target(c); !c.Async && len(c.Held) > 0 && callee != "" {
				callees[callee] = true
			}
		}
	}
	reachableAcqs := p.reachableAcqs(callees)

	var out []packageLockEdge
	for _, caller := range sorted(p.calls) {
		callerPkg := p.funcPkg[caller]
		for _, c := range p.calls[caller] {
			if c.Async || len(c.Held) == 0 {
				continue
			}
			callee, recv := p.target(c)
			if callee == "" {
				continue
			}
			for _, acq := range reachableAcqs[callee] {
				// Same-package transitive calls are already analyzed by internal/locks.
				if callerPkg != "" && callerPkg == acq.pkg {
					continue
				}
				acq.lockAcq = acq.before(incoming{call: c, recv: recv})
				for _, h := range c.Held {
					if h.ID == acq.Lock {
						continue
					}
					gates := mergeGates(acq.Gates, c.Held, h.ID, acq.Lock)
					out = append(out, packageLockEdge{
						lockEdge: lockEdge{
							From:     h.ID,
							To:       acq.Lock,
							FromName: h.Name,
							ToName:   acq.Name,
							FromExcl: h.Excl,
							ToExcl:   acq.Excl,
							Func:     caller,
							Symbol:   acq.Symbol,
							File:     acq.File,
							Line:     acq.Line,
							Column:   acq.Column,
							Gates:    gates,
							Held:     h.At,
							Taken:    acq.At,
							After:    acq.After,
							Tests:    acq.Tests,
						},
						pkg:      acq.pkg,
						crossPkg: true,
						assumed:  acq.assumed || p.assumes(c),
					})
				}
			}
		}
	}
	return out
}

// reachableAcqs returns the acquisitions of each of the functions fns, and of those that it calls through up to maxTransitiveLockDepth
// synchronous calls. The result for a function and a number of calls does not depend on the way to the function, so the search needs it only
// one time. The number of calls also ends the search for functions that call each other.
func (p *Program) reachableAcqs(fns map[string]bool) map[string][]packageLockAcq {
	levels := []map[string]bool{fns} // the functions after each number of calls
	for range maxTransitiveLockDepth {
		next := make(map[string]bool)
		for fn := range levels[len(levels)-1] {
			for _, c := range p.calls[fn] {
				if callee, _ := p.target(c); !c.Async && callee != "" {
					next[callee] = true
				}
			}
		}
		levels = append(levels, next)
	}
	var below map[string][]packageLockAcq // the result for the next level
	for _, level := range slices.Backward(levels) {
		here := make(map[string][]packageLockAcq, len(level))
		for fn := range level {
			here[fn] = p.acqsOf(fn, below)
		}
		below = here
	}
	return below
}

// acqsOf returns the acquisitions of fn, and those of below for the functions that it calls. Many calls can give the same one.
func (p *Program) acqsOf(fn string, below map[string][]packageLockAcq) []packageLockAcq {
	type site struct {
		lock, file   string
		line, column int
	}
	out := slices.Clone(p.lockAcqs[fn])
	known := make(map[site][]packageLockAcq)
	for _, c := range p.calls[fn] {
		callee, recv := p.target(c)
		if c.Async || callee == "" {
			continue
		}
		for _, acq := range below[callee] {
			acq.lockAcq = acq.before(incoming{call: c, recv: recv})
			acq.assumed = acq.assumed || p.assumes(c)
			if len(c.Held) > 0 {
				acq.Gates = mergeGates(acq.Gates, c.Held, acq.Lock, "")
			}
			at := site{acq.Lock, acq.File, acq.Line, acq.Column}
			if !slices.ContainsFunc(known[at], func(o packageLockAcq) bool { return reflect.DeepEqual(o, acq) }) {
				known[at] = append(known[at], acq)
				out = append(out, acq)
			}
		}
	}
	return out
}

// before returns the acquisition a of the function that c calls, as the caller sees it.
func (a lockAcq) before(c incoming) lockAcq {
	a.Tests = a.Tests.With(c.Tests)
	a.After = max(a.After, min(c.After, engine.MayWait))
	if a.At != nil {
		at, ok := before(c, *a.At)
		if a.At = &at; !ok {
			a.At = nil
		}
	}
	return a
}

// computeCallerGates computes, for each non-entry, non-interface-boxed function
// that has at least one known caller, the locks held across EVERY incoming
// synchronous call path.
func (p *Program) computeCallerGates() map[string][]lockGate {
	// Methods of types boxed into interfaces can be invoked through open or
	// high-fan-out interfaces that p.runners().callers omits, so do not assume
	// p.runners().callers is exhaustive for them.
	boxedMethods := make(map[string]bool)
	for _, methods := range p.boxed {
		for _, m := range methods {
			if m.Func != "" {
				boxedMethods[m.Func] = true
			}
		}
	}
	callers := make(map[string][]incoming) // only for the functions with callers that are all known
	for fn, calls := range p.runners().callers {
		if !p.values[fn] && !boxedMethods[fn] && len(p.runners().entries[fn]) == 0 && len(p.runners().starters[fn]) == 0 &&
			!slices.ContainsFunc(calls, func(c incoming) bool { return c.Async }) {
			callers[fn] = calls
		}
	}
	// Each step uses the result of the step before it, so the last one knows the callers up to maxTransitiveLockDepth calls away. A function
	// that calls itself gets a lock only from a caller that holds it.
	gates := make(map[string][]lockGate)
	for range maxTransitiveLockDepth + 1 {
		next := make(map[string][]lockGate)
		for fn, calls := range callers {
			common := mergeGates(calls[0].Held, gates[calls[0].Caller], "", "")
			for _, c := range calls[1:] {
				common = intersectGates(common, mergeGates(c.Held, gates[c.Caller], "", ""))
			}
			if len(common) > 0 {
				next[fn] = common
			}
		}
		gates = next
	}
	return gates
}

// intersectGates returns the sorted intersection of a and b, keeping a gate
// exclusive only when it is exclusive in both slices.
func intersectGates(a, b []lockGate) []lockGate {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	inB := make(map[string]bool, len(b))
	for _, g := range b {
		inB[g.ID] = inB[g.ID] || g.Excl
	}
	var out []lockGate
	for _, g := range a {
		if exclB, ok := inB[g.ID]; ok {
			out = append(out, lockGate{ID: g.ID, Excl: g.Excl && exclB})
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, func(x, y lockGate) int { return strings.Compare(x.ID, y.ID) })
	return out
}

// mergeGates returns the sorted union of base and extra, excluding skipA and skipB.
func mergeGates(base, extra []lockGate, skipA, skipB string) []lockGate {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	byID := make(map[string]bool, len(base)+len(extra))
	for _, g := range base {
		if g.ID != "" && g.ID != skipA && g.ID != skipB {
			byID[g.ID] = byID[g.ID] || g.Excl
		}
	}
	for _, g := range extra {
		if g.ID != "" && g.ID != skipA && g.ID != skipB {
			byID[g.ID] = byID[g.ID] || g.Excl
		}
	}
	if len(byID) == 0 {
		return nil
	}
	out := make([]lockGate, 0, len(byID))
	for id, excl := range byID {
		out = append(out, lockGate{ID: id, Excl: excl})
	}
	slices.SortFunc(out, func(a, b lockGate) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// crossPackageInversion returns a finding for two orders of the same two locks that can block
// each other, if there are such orders. It prefers two orders that the program proves, and then two orders of the same objects in two
// runs: a function can also take the lock of another object of the type.
func (p *Program) crossPackageInversion(info report.RuleInfo, orders, opposite []packageLockEdge) (claim.Finding, bool) {
	var best claim.Finding
	found, same := false, false // same is true if best has the same objects in two runs
	for _, a := range orders {
		for _, b := range opposite {
			if a.pkg == b.pkg && !a.crossPkg && !b.crossPkg {
				continue // intra-package direct pairs are reported by internal/locks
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
			var about *claim.Claim
			if use, ok := p.order(b.lockEdge); ok {
				if change, ok := p.order(a.lockEdge); ok {
					about = claim.OppositeOrders(use, change)
				}
			}
			meets := false
			if a.assumed || b.assumed {
				f.Assume(claim.KnownCode.String())
			} else if about != nil {
				o := p.meet(about)
				if o.evidence == claim.Proof && len(o.open) == 0 {
					return claim.Of(f, about), true
				}
				meets = o.evidence != claim.None || len(o.open) > 0
			}
			if !found || meets && !same {
				best, found, same = claim.Of(f, about), true, meets
			}
		}
	}
	return best, found
}

// order returns the order of the edge e in the frame of a function in which one object leads
// to both locks. This is the function of e, or one that calls it, as in
//
//	func (h *hub) notify() { h.store.Notify(h) } // Notify holds a lock of the store and takes one of h
func (p *Program) order(e lockEdge) (claim.LockOrder, bool) {
	if e.Held == nil || e.Taken == nil {
		return claim.LockOrder{}, false
	}
	order := claim.LockOrder{Func: e.Func, Held: *e.Held, Taken: *e.Taken, After: e.After, Tests: e.Tests}
	return p.oneRoot(order, 0)
}

func (p *Program) oneRoot(o claim.LockOrder, depth int) (claim.LockOrder, bool) {
	if o.OneRoot() {
		return o, true
	}
	if depth == maxTransitiveLockDepth {
		return o, false
	}
	for _, c := range p.runners().callers[o.Func] {
		// The claim does not tell the other locks of the caller. A call through an interface
		// must have only one possible function.
		if callee, _ := p.target(c.call); callee != o.Func || c.Locked || p.assumes(c.call) {
			continue
		}
		held, ok := before(c, o.Held)
		taken, also := before(c, o.Taken)
		if !ok || !also {
			continue
		}
		after := max(o.After, min(c.After, engine.MayWait))
		if up, ok := p.oneRoot(claim.LockOrder{Func: c.Caller, Held: held, Taken: taken, After: after, Tests: o.Tests.With(c.Tests)}, depth+1); ok {
			return up, true
		}
	}
	return o, false
}

// setupOnly reports whether fn is only reached during startup setup and is not
// transitively reachable from any request handler or goroutine.
func (p *Program) setupOnly(fn string) bool {
	if !p.setup[fn] {
		return false
	}
	seen := map[string]bool{fn: true}
	work := []string{fn}
	for len(work) > 0 {
		cur := work[len(work)-1]
		work = work[:len(work)-1]
		if _, ok := p.requests[cur]; ok || len(p.runners().starters[cur]) > 0 || len(p.runners().entries[cur]) > 0 {
			return false
		}
		for _, c := range p.runners().callers[cur] {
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
	hasGate := func(e lockEdge, id string, otherExcl bool) bool {
		if id == e.From || id == e.To {
			return false
		}
		for _, g := range e.Gates {
			if g.ID == id && (g.Excl || otherExcl) {
				return true
			}
		}
		return false
	}
	if hasGate(a, b.From, b.FromExcl) || hasGate(b, a.From, a.FromExcl) {
		return true
	}
	for _, ga := range a.Gates {
		if ga.ID != a.From && ga.ID != a.To && hasGate(b, ga.ID, ga.Excl) {
			return true
		}
	}
	return false
}
