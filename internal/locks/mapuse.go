package locks

import (
	"fmt"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/lockset"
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
			if a.private || !engine.IsMap(a.base.Type()) || seen[frame] || p.handled(a.pos) {
				continue
			}
			if p.holdsMapProtection(a, c) {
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

	// Cross-package protected map getters: when no local writes exist because
	// mutations live in the declaring package, consult imported ReturnAlias facts.
	var foreignFound []violation
	seenForeign := map[string]bool{}
	for _, a := range p.data[d] {
		if a.from == nil || !a.from.foreignMutated || a.from.guardLock == "" {
			continue
		}
		frame := engine.Frame(a.fi.Fn).String()
		if a.private || !engine.IsMap(a.base.Type()) || seenForeign[frame] || p.handled(a.pos) {
			continue
		}
		c := a.from.guardLock
		if p.holdsMapProtection(a, c) {
			continue
		}
		ref, escReason := p.escaped(a, c)
		if ref == nil {
			if escReason != "" {
				p.traceAt(a.pos, "map-use-after-unlock: %s silent (%s)", strings.TrimSuffix(string(d), "[*]"), escReason)
			}
			continue
		}
		seenForeign[frame] = true
		foreignFound = append(foreignFound, violation{
			dataAccess: a,
			c:          c,
			evidence:   []report.Evidence{{Pos: ref.at.Pos(), Label: fmt.Sprintf("the map is returned after releasing %s, without copying", c)}},
		})
	}
	if len(foreignFound) > 0 {
		p.reportForeignMapUse(foreignFound)
	}
}

// holdsMapProtection reports whether access a is protected by a lock for the
// map's receiver. If a holds any lock other than c, it conservatively returns
// true; if a holds c only on a proven distinct receiver instance (e.g. b.mu
// while the map came from a.GetMap()), it returns false.
func (p *protection) holdsMapProtection(a *dataAccess, c lockClass) bool {
	if len(a.locks) == 0 && len(a.maybe) == 0 {
		return false
	}
	if a.from == nil || a.from.recv == nil {
		return true
	}
	// If any lock of a different class is held or maybe-held, stay conservative.
	for k := range a.locks {
		if k != c {
			return true
		}
	}
	for k := range a.maybe {
		if k != c {
			return true
		}
	}
	return p.canGuard(a.fi.Fn, a.point, a.from.recv, c)
}

// canGuard reports whether a lock of the class c that fn holds at point can be the lock
// of the object owner. It reports false only if owner is one parameter of fn, and each
// such lock belongs to a different parameter:
//
//	func (g *Graph) Merge(other *Graph) {
//		g.mu.Lock() // does not protect other.edges
func (p *protection) canGuard(fn *ssa.Function, point lockset.Point, owner ssa.Value, c lockClass) bool {
	param, ok := owner.(*ssa.Parameter)
	if !ok || param.Parent() != fn {
		return true
	}
	index := slices.Index(fn.Params, param)
	other := func(k engine.LockKey) bool {
		kc, ok := p.class(fn, k)
		if !ok || kc != c {
			return true // a lock of a different class
		}
		return k.Origin == engine.LockOriginParamField && k.ParamIdx != index &&
			k.ParamIdx >= 0 && k.ParamIdx < len(fn.Params) &&
			types.Identical(fn.Params[k.ParamIdx].Type(), param.Type())
	}
	for k := range point.Locks {
		if !other(k) {
			return true
		}
	}
	for k := range point.Maybe {
		if !other(k) {
			return true
		}
	}
	return false
}

func (p *protection) reportForeignMapUse(found []violation) {
	v := found[0]
	evidence := append([]report.Evidence{}, v.evidence...)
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
		fmt.Sprintf("map %s is %s after the release of %s; methods of its package change the same map with the lock held",
			name, v.verb(), v.c), evidence)
	f.Title = fmt.Sprintf("map %s is %s after %s was released", name, v.verb(), v.c)
	p.findings = append(p.findings, claim.Of(f, p.claim(v.dataAccess)))
	p.traceAt(v.pos, "map-use-after-unlock: %s reported (cross-package)", name)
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
	p.findings = append(p.findings, claim.Of(f, p.claim(v.dataAccess)))
	p.traceAt(v.pos, "map-use-after-unlock: %s reported", name)
}
