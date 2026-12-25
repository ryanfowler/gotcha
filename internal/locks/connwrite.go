package locks

import (
	"fmt"
	"go/token"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/facts"
	"github.com/ryanfowler/gotcha/internal/lockset"
	"github.com/ryanfowler/gotcha/internal/report"
)

// connWrites holds the writes to the connection in one field.
type connWrites struct {
	limit  *engine.Limit
	writes []*access
}

// checkConnWrites reports a write to a connection without the lock that other
// writes to the same connection hold, as in
//
//	func (c *client) send(v any) error {
//		c.mu.Lock()
//		defer c.mu.Unlock()
//		return c.conn.WriteJSON(v)
//	}
//
//	func (c *client) ping() error {
//		return c.conn.WriteMessage(websocket.PingMessage, nil)
//	}
//
// Only one goroutine at a time can write to such a connection. The lock in
// send shows that more than one goroutine writes to it.
func (r *runner) checkConnWrites() {
	found := r.connWrites()
	for _, name := range slices.Sorted(maps.Keys(r.structs)) {
		s := r.structs[name]
		if s.skip != "" {
			continue
		}
		for _, f := range r.sortedFields(s) {
			if conn := found[f]; conn != nil {
				r.reportConnWrite(s, f, conn)
			}
		}
	}
}

// connWrites returns the writes to connections in fields of the package.
func (r *runner) connWrites() map[*fieldStats]*connWrites {
	found := make(map[*fieldStats]*connWrites)
	for _, fi := range r.locks.Funcs {
		if !r.cfg.IncludeTests && r.inTestFile(fi.Fn.Pos()) {
			continue
		}
		for _, site := range fi.Calls {
			object, limit := engine.ExclusiveCall(site.Instr.Common())
			if limit == nil || !limit.Write {
				continue
			}
			a, f := r.connAccess(fi, site, object)
			if a == nil || a.touch.Once || a.touch.Private {
				continue
			}
			if a.unlocked() && r.opens(fi.Fn, f, maxOpenDepth) {
				continue
			}
			if found[f] == nil {
				found[f] = &connWrites{limit: limit}
			}
			found[f].writes = append(found[f].writes, a)
		}
	}
	return found
}

// maxOpenDepth is the number of calls through which opens looks for the store of a connection.
const maxOpenDepth = 3

// opens reports whether fn stores a new connection in the field f, or runs only for
// functions that do. Such code often does a handshake before other goroutines use the
// connection.
func (r *runner) opens(fn *ssa.Function, f *fieldStats, depth int) bool {
	if slices.ContainsFunc(f.accesses, func(a *access) bool {
		return a.touch.Fn == fn && a.touch.Kind == accessWrite && !a.touch.Pointee && !a.touch.Contents && !storesNil(a.touch.Addr)
	}) {
		return true
	}
	callers := r.sched.callers[fn]
	return depth > 0 && len(callers) > 0 && len(r.sched.starts[fn]) == 0 && !slices.ContainsFunc(callers, func(site *lockset.CallSite) bool {
		return !r.opens(site.Caller, f, depth-1)
	})
}

// storesNil reports whether each store to the field at addr stores nil, as code does when it
// closes a connection.
func storesNil(addr *ssa.FieldAddr) bool {
	return !slices.ContainsFunc(*addr.Referrers(), func(ref ssa.Instruction) bool {
		store, ok := ref.(*ssa.Store)
		return ok && !engine.IsNilConst(store.Val)
	})
}

// connAccess returns the access of a call to the object in a field, with the
// locks that the call holds. The code can load the field before it takes the
// lock.
func (r *runner) connAccess(fi *lockset.FuncInfo, site *lockset.CallSite, object ssa.Value) (*access, *fieldStats) {
	load, ok := object.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return nil, nil
	}
	i := slices.IndexFunc(fi.Touches, func(t *lockset.Touch) bool { return ssa.Value(t.Addr) == load.X })
	if i < 0 {
		return nil, nil
	}
	f := r.fieldOf[r.byTouch[fi.Touches[i]]]
	if f == nil {
		return nil, nil
	}
	t := *fi.Touches[i]
	at := fi.AtCall(site)
	t.Pos, t.Kind = site.Instr.Pos(), accessWrite
	t.Locks, t.Maybe, t.Ambiguous = at.Locks, at.Maybe, at.Unknown || t.MaybePrivate
	return newAccess(&t), f
}

func (r *runner) reportConnWrite(s *structStats, f *fieldStats, conn *connWrites) {
	slices.SortFunc(conn.writes, r.byPosition)
	locked := make(map[guardID][]*access)
	for _, a := range conn.writes {
		for g, h := range a.guards {
			if h.mode == facts.LockExclusive {
				locked[g] = append(locked[g], a)
			}
		}
	}
	if len(locked) == 0 {
		return
	}
	guard := slices.MaxFunc(slices.SortedFunc(maps.Keys(locked), compareGuards), func(a, b guardID) int {
		return len(locked[a]) - len(locked[b])
	})
	// One function often does all writes of a goroutine. Its lock is then for other data.
	i := slices.IndexFunc(conn.writes, func(a *access) bool {
		return a.unlocked() && guard.match(a.touch) != scopeDifferent &&
			slices.ContainsFunc(locked[guard], func(l *access) bool { return l.touch.Fn != a.touch.Fn })
	})
	if i < 0 {
		return
	}
	a := conn.writes[i]
	name := r.guardName(s, &fieldStats{accesses: conn.writes}, guard)
	examples, evidence := r.examples(locked[guard], "writes with "+name+" held")
	evidence = append(evidence, report.Evidence{Pos: a.touch.Pos, Label: "writes without " + name, Kind: report.StepConflict})
	msg := fmt.Sprintf("%s.%s is %s without %s, but other writes hold it (%s); %s",
		s.obj.Name(), f.name, conn.limit.Verb, name, examples, conn.limit.Text)
	title := fmt.Sprintf("A write to %s.%s does not hold %s", s.obj.Name(), f.name, name)
	r.emit(s, report.RuleConnWrite, a.touch.Pos, r.symbol(a.touch.Fn, s, f), title, msg, evidence, nil)
}
