package races

import (
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file handles a dynamic call that can run one of several functions:
//
//	type sink interface{ put(t *tally, v string) }
//
//	func (w *writer) write(t *tally, v string) { w.out.put(t, v) }
//
// The call graph of the package gives the callees: the functions that
// the package stores in the called value; see engine.Program.Callees. A
// caller cannot tell which callee runs. Thus it gets only the accesses
// that every callee makes.

// importEachCallee adds the accesses that every callee of a dynamic call
// makes. It reports whether the callees are known.
func (c *checker) importEachCallee(s *summary, call *ssa.Call, held map[ssa.Instruction]heldLocks) bool {
	targets := c.prog.Callees(call)
	if len(targets) < 2 {
		return false
	}
	for _, fn := range targets {
		if !c.isLocal(fn) {
			return false
		}
	}
	common := call.Common()
	args := common.Args
	if common.IsInvoke() {
		args = append([]ssa.Value{common.Value}, args...)
	}
	// groups holds, for each access of the first callee, the same access
	// in each other callee.
	var keys []coverKey
	groups := make(map[coverKey][]*access)
	for i, fn := range targets {
		if len(fn.Params) != len(args) {
			return true
		}
		t := target{callback: callback{fn: fn}, args: args, ctx: make(context)}
		inner := c.summary(fn, t.ctx)
		if inner == nil || inner.ends {
			return true
		}
		s.inheritTruncation(inner)
		move := c.translator(s, call, inner, t)
		seen := make(map[coverKey]bool)
		for _, a := range c.certain(inner) {
			loc, ok := move(a.loc)
			if !ok || a.once != nil {
				continue
			}
			origAt := a.at
			a.enter &= inner.freeAt(origAt)
			a.release |= inner.afterAt(origAt)
			a.loc, a.at = loc, call
			a.open = a.open || !c.prog.KnowsCallees(call)
			a.calls = prependCalls([]token.Pos{call.Pos()}, a.calls)
			a.held = a.held.translated(move).union(held[call])
			// A value of the callee that the caller cannot name divides
			// the work in a way that the caller does not know.
			var splitOn []engine.Location
			for _, l := range a.splitOn {
				if l, ok := move(l); ok {
					splitOn = append(splitOn, l)
				} else {
					a.split = true
				}
			}
			a.splitOn = splitOn
			c.noteSplit(&a, call)
			k := keyOf(&a)
			if seen[k] {
				continue
			}
			seen[k] = true
			if i == 0 {
				keys = append(keys, k)
			} else if len(groups[k]) != i {
				continue // a callee before this one does not make the access
			}
			groups[k] = append(groups[k], &a)
		}
	}
	for _, k := range keys {
		if members := groups[k]; len(members) == len(targets) {
			s.add(c, c.representative(s, members))
		}
	}
	return true
}
