package reach

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/report"
)

// This file reports the rules request-race and lazy-init-race. Their findings come only
// from the data of the summaries: no analysis of one package makes a claim for them.

// Races returns the data that requests change without a lock. All the data that
// one function changes is one finding. The rules are the rules to report.
func (p *Program) Races(rules map[string]bool) []report.Finding {
	p.prepare()
	var out []report.Finding
	var names []string
	var extra [][]report.EvidenceStep
	byFunc := make(map[string]int) // the index in out
	for _, d := range p.data {
		f, ok := p.race(d, report.RuleRequestRace)
		if !ok {
			f, ok = p.raceWithGoroutine(d)
		}
		ok = ok && rules[f.Rule]
		if !ok && rules[report.RuleLazyInitRace] {
			f, ok = p.race(d, report.RuleLazyInitRace)
		}
		if !ok {
			continue
		}
		key := f.Rule + " " + f.File + " " + f.Symbol
		i, seen := byFunc[key]
		if !seen {
			byFunc[key] = len(out)
			out = append(out, f)
			names = append(names, d.Name)
			extra = append(extra, nil)
			continue
		}
		first, name := &out[i], d.Name
		if cmp.Or(cmp.Compare(len(f.Assumptions), len(first.Assumptions)), cmp.Compare(f.Line, first.Line)) < 0 { // proven comes first
			*first, f = f, *first
			names[i], name = name, names[i]
		}
		first.Consequence = report.Worse(first.Consequence, f.Consequence)
		extra[i] = append(extra[i], report.EvidenceStep{File: f.File, Line: f.Line, Column: f.Column,
			Label: "the same function changes " + name, Kind: report.StepConflict})
	}
	for i := range out {
		if len(extra[i]) > 0 {
			out[i].Evidence = append(out[i].Evidence, extra[i]...)
		}
	}
	return out
}

// clash is a write to a datum, and a use of it at the same time.
type clash struct {
	use, change use
	runs        meeting
	// assumed has the assumptions of the finding. Their number tells how good the clash is, so they come before the texts of the finding.
	assumed []string
}

// race returns a finding of the rule for the first write to d that two requests
// make at the same time. Such a write competes with itself. The write with the fewest assumptions is the best one.
func (p *Program) race(d packageDatum, rule string) (report.Finding, bool) {
	best, ok := p.raceOfRequests(d, rule)
	if !ok {
		return report.Finding{}, false
	}
	w, request := best.change, p.path(best.runs.a)
	why := fmt.Sprintf("requests share it: each request for the handler %s can do this at the same time", shortName(request.fn))
	if request.event {
		why = fmt.Sprintf("connections or messages share it: each one that %s handles can do this at the same time", shortName(request.fn))
	}
	f := d.finding(best, trigger(request, request, &claim.Claim{}), why)
	if request.event {
		f.Evidence[0].Label = "the goroutine for each connection or message changes it here"
	}
	if other, ok := p.otherUse(d, w, best.runs.a); ok {
		f.Evidence = append(f.Evidence, other)
	}
	return f, true
}

func (p *Program) raceOfRequests(d packageDatum, rule string) (best clash, found bool) {
	for _, w := range d.Uses {
		if !w.Write || !w.free() || w.rule() != rule || w.Lazy && (p.early[w.Func] || p.setUp(d)) && !p.resets(d) {
			continue
		}
		own := "" // the assumption about the write
		if w.Renews && (d.Born || p.early[w.Func] || p.setUp(d)) {
			own = "A request replaces the value that the program sets at its start."
		} else if w.NotZero && !p.changes(d) {
			own = "The old value can satisfy the condition of the write."
		}
		requests := only(p.arrivals(w.Place), func(a arrival) bool { return a.inRequest() })
		for m := range p.pairs(w.Access, w.Access, only(requests, func(a arrival) bool { return a.free() }), requests) {
			assumed := p.assumed(m, w, w)
			if own != "" {
				assumed = append(assumed, own)
			}
			if !found || len(assumed) < len(best.assumed) {
				best, found = clash{w, w, m, assumed}, true
			}
			if len(assumed) == 0 {
				return best, true
			}
		}
	}
	return best, found
}

// assumed returns the assumptions with which two runs that meet race.
func (p *Program) assumed(m meeting, use, change use) []string {
	var out []string
	if change.Append {
		out = append(out, "The slice has spare capacity.")
	}
	return append(append(out, p.shown(m, use.Access, change.Access).Open()...), p.doubts(m, use.Access, change.Access)...)
}

// raceWithGoroutine returns a finding for a write to d that a goroutine makes
// again and again, while requests use d. Neither of the two holds a lock. The
// guards of the goroutine do not count: there is one such goroutine. A goroutine
// that a request starts runs while other requests run, and one write is sufficient.
func (p *Program) raceWithGoroutine(d packageDatum) (report.Finding, bool) {
	best, ok := p.raceOfGoroutine(d)
	if !ok {
		return report.Finding{}, false
	}
	u, w := best.use, best.change
	use, change := p.path(best.runs.a), p.path(best.runs.b)
	change.started = best.runs.b.single
	why := fmt.Sprintf("requests use it at the same time: %s runs in %s, and the handler %s leads to %s", w.Symbol, change, shortName(use.fn), u.Symbol)
	if use.event {
		why = fmt.Sprintf("connections or messages use it at the same time: %s runs in %s, and %s leads to %s", w.Symbol, change, use, u.Symbol)
	}
	f := d.finding(best, trigger(use, change, &claim.Claim{}), why)
	f.Evidence[0].Label = "the goroutine changes it here, again and again"
	if change.started {
		f.Evidence[0].Label = "the goroutine changes it here"
	}
	f.Evidence = append(f.Evidence, report.EvidenceStep{File: u.File, Line: u.Line, Column: u.Column,
		Label: u.Symbol + " uses it without a lock", Kind: report.StepConflict})
	return f, true
}

func (p *Program) raceOfGoroutine(d packageDatum) (best clash, found bool) {
	requests := make([][]arrival, len(d.Uses)) // for each use
	for i, u := range d.Uses {
		if u.free() {
			requests[i] = only(p.arrivals(u.Place), func(a arrival) bool {
				return a.free() && a.inRequest() && !claim.HasElement(p.syms.str(a.path))
			})
		}
	}
	for _, w := range d.Uses {
		if !w.Write || w.Locked || w.Lazy || w.Append {
			continue
		}
		goroutines := only(p.arrivals(w.Place), func(a arrival) bool {
			return !a.locked() && !a.inRequest() && (a.single || w.Again || a.again)
		})
		if len(goroutines) == 0 {
			continue
		}
		for i, u := range d.Uses {
			if u.Symbol == w.Symbol && u.pkg == w.pkg {
				continue
			}
			for m := range p.pairs(u.Access, w.Access, requests[i], goroutines) {
				assumed := p.assumed(m, u, w)
				if !found || len(assumed) < len(best.assumed) {
					best, found = clash{u, w, m, assumed}, true
				}
				if len(assumed) == 0 {
					return best, true
				}
			}
		}
	}
	return best, found
}

// only returns the arrivals for which keep is true.
func only(arrivals []arrival, keep func(arrival) bool) []arrival {
	var out []arrival
	for _, a := range arrivals {
		if keep(a) {
			out = append(out, a)
		}
	}
	return out
}

// setUp reports whether the setup code gives d its value. A lazy write in a request is
// then for a program that does not call the setup code. The setup code can register the handler
// before it sets d: usually, the server starts only after both.
func (p *Program) setUp(d packageDatum) bool {
	return slices.ContainsFunc(d.Uses, func(u use) bool { return u.Lazy && (p.setup[u.Func] || p.registers(u.Func)) }) ||
		slices.ContainsFunc(d.SetIn, func(fn string) bool {
			return p.setup[fn] || p.registers(fn) || strings.HasSuffix(fn, ".main") && !strings.HasSuffix(fn, ").main")
		})
}

// registers reports whether fn gives a handler to a server, and does not run in a request itself.
func (p *Program) registers(fn string) bool {
	if _, inRequest := p.requests[fn]; inRequest {
		return false
	}
	return p.registrars[fn]
}

// changes reports whether other code than the writes that depend on the old value gives d a value.
func (p *Program) changes(d packageDatum) bool {
	renews := func(fn string) bool {
		return slices.ContainsFunc(d.Uses, func(u use) bool { return u.Renews && u.Func == fn })
	}
	return slices.ContainsFunc(d.SetIn, func(fn string) bool { return !renews(fn) }) ||
		slices.ContainsFunc(d.Uses, func(u use) bool { return u.Write && !u.Lazy && !u.Renews })
}

// resets reports whether a request can remove the value of d at any time. A lazy write can
// then occur more than one time.
func (p *Program) resets(d packageDatum) bool {
	return slices.ContainsFunc(d.Uses, func(u use) bool {
		_, inRequest := p.requests[u.Func]
		return u.Write && !u.Lazy && !u.Keeps && inRequest
	})
}

// otherUse returns a use of the object o in another function than that of w.
func (p *Program) otherUse(d packageDatum, w use, o arrival) (report.EvidenceStep, bool) {
	for _, u := range d.Uses {
		if u.Symbol == w.Symbol && u.pkg == w.pkg {
			continue
		}
		for _, x := range p.arrivals(u.Place) {
			if x.sameObject(o) {
				verb := "reads"
				if u.Write {
					verb = "writes"
				}
				return report.EvidenceStep{File: u.File, Line: u.Line, Column: u.Column,
					Label: fmt.Sprintf("%s also %s it", u.Symbol, verb), Kind: report.StepConflict}, true
			}
		}
	}
	return report.EvidenceStep{}, false
}

// finding returns the finding for a clash about d. The text why tells which other
// code runs at the same time.
func (d packageDatum) finding(c clash, trigger, why string) report.Finding {
	w := c.change
	rule := w.rule()
	info, _ := report.LookupRule(rule)
	impact := info.Impact()
	impact.Consequence, impact.Exposure = d.Consequence, report.ExposureRequest
	impact.Trigger = trigger
	for _, what := range c.assumed {
		impact.Assume(what)
	}
	what := d.Name
	if w.Append {
		what = "the memory of the slice " + strings.Split(what, " in ")[0]
	}
	if w.Map {
		impact.Consequence, what = report.ConsequenceCrash, "the map "+d.Name
	}
	pkg := w.pkg
	if pkg == "" {
		pkg = d.pkg
	}
	return report.Finding{
		Rule: rule, Severity: info.Severity,
		Message: fmt.Sprintf("%s changes %s without a lock, but %s", w.Symbol, what, why),
		Title:   fmt.Sprintf("%s changes without a lock while requests use it", what),
		File:    w.File, Line: w.Line, Column: w.Column,
		Package: pkg, Symbol: w.Symbol, Func: w.Func,
		Impact: impact,
		Evidence: []report.EvidenceStep{{File: w.File, Line: w.Line, Column: w.Column,
			Label: "each request changes it here", Kind: report.StepConflict}},
	}
}
