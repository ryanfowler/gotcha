package locks

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

// checkMapUse reports a map that the code gets with a lock held, and then
// uses after the release of that lock, as in
//
//	s.mu.Lock()
//	conns := s.conns // the same map, not a copy
//	s.mu.Unlock()
//	for c := range conns {
//
// if another function changes the map in place with the lock held. The
// runtime stops the program if it sees the two accesses at the same time.
//
// Each write to the map must hold the lock. One finding contains all the
// uses of the map.
func (p *protection) checkMapUse(d datum) {
	if !strings.HasSuffix(string(d), "[*]") {
		return
	}
	locks := p.guards(d)
	for _, c := range slices.Sorted(maps.Keys(locks)) {
		var found []violation
		seen := map[string]bool{}
		for _, a := range p.data[d] {
			frame := engine.Frame(a.fi.Fn).String()
			if a.private || !isMap(a.base.Type()) || seen[frame] || p.reported[a.pos] || len(a.locks) > 0 || len(a.maybe) > 0 {
				continue
			}
			ref, escReason := p.escaped(a, c)
			if ref == nil {
				if escReason != "" {
					p.traceAt(a.pos, "map-use-after-unlock: %s silent (%s)", strings.TrimSuffix(string(d), "[*]"), escReason)
				}
				continue
			}
			i := slices.IndexFunc(locks[c], func(w *dataAccess) bool {
				return !p.registers(w) && engine.Frame(w.fi.Fn) != engine.Frame(a.fi.Fn) && p.sched.parallel(w.instr, a.instr, true)
			})
			if i < 0 {
				continue
			}
			seen[frame] = true
			found = append(found, violation{dataAccess: a, c: c, write: locks[c][i],
				evidence: []report.Evidence{{Pos: ref.at.Pos(), Label: fmt.Sprintf("the map is read with %s held, but not copied", c)}}})
		}
		if len(found) > 0 {
			p.reportMapUse(found)
			return
		}
	}
}

// registers reports whether write w adds to a package variable in a function
// that only other packages call. Such a variable is often a registry, and the
// other packages fill it from their init functions.
func (p *protection) registers(w *dataAccess) bool {
	return isRegistry(w.from) && p.calledByOthers(w.fi.Fn) && len(p.sched.callers[w.fi.Fn]) == 0
}

func (p *protection) reportMapUse(found []violation) {
	v := found[0]
	at := p.pass.Fset.Position(v.write.pos)
	evidence := append([]report.Evidence{{Pos: v.write.pos, Label: fmt.Sprintf("the map is changed with %s held", v.c), Kind: report.StepConflict}}, v.evidence...)
	for i, o := range found {
		p.reported[o.pos] = true
		if i <= maxPlaces {
			evidence = append(evidence, report.Evidence{Pos: o.pos, Label: fmt.Sprintf("the same map is %s without %s", o.verb(), v.c), Kind: report.StepConflict})
		}
	}
	if !p.cfg.enabled(report.RuleMapAfterUnlock) {
		return
	}
	name := strings.TrimSuffix(string(v.data), "[*]")
	f := report.Emit(p.pass, report.RuleMapAfterUnlock, v.pos,
		fmt.Sprintf("%s:%s", engine.Frame(v.fi.Fn).RelString(p.pass.Pkg), name),
		fmt.Sprintf("map %s is %s after the release of %s; %s changes the same map at %s:%d with the lock held",
			name, v.verb(), v.c, engine.Frame(v.write.fi.Fn).Name(), filepath.Base(at.Filename), at.Line), evidence)
	f.Title = fmt.Sprintf("map %s is %s after %s was released", name, v.verb(), v.c)
	f.Claim = p.claim(v.dataAccess)
	p.findings = append(p.findings, f)
	p.traceAt(v.pos, "map-use-after-unlock: %s reported", name)
}
