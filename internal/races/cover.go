package races

import (
	"cmp"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds the accesses that a call makes on every path.
//
// One access under a condition is no evidence for a caller. But two
// branches can make the same access:
//
//	if n <= cap(b.buf) {
//		b.buf = b.buf[:n]
//	} else {
//		b.buf = make([]byte, n)
//	}
//
// Each store depends on the state, but each call has written b.buf when
// it ends. The accesses "cover" the function: each path from the entry
// to a return or to a panic goes through one of them.
//
// A function can also make an access exactly when it returns true, as a
// fast path does. Then the access covers the branch of the caller that
// the result selects:
//
//	if !b.tryGrow(n) {
//		b.grow(n)
//	}

const (
	// maxCoverBlocks and maxCoverGroups limit the work for one function.
	maxCoverBlocks = 512
	maxCoverGroups = 32
	maxResultUses  = 32
)

// resultAccess is an access that a call makes whenever the call returns
// with a given value of one boolean result.
type resultAccess struct {
	access
	result int  // the index of the result
	when   bool // the value of the result
}

// coverKey identifies the accesses that are interchangeable for a caller.
type coverKey struct {
	appendLen int64
	root      ssa.Value
	path      string
	use       use
	write     bool
	atomic    bool
}

func keyOf(a *access) coverKey {
	return coverKey{appendLen: a.appendLen, root: a.loc.Root, path: a.loc.Path, use: a.use, write: a.write, atomic: a.atomic}
}

// certain returns the accesses that every call of s makes. The caller must not change the result.
func (c *checker) certain(s *summary) []access {
	c.cover(s)
	return s.certain
}

// conditional returns the accesses that a call of s makes whenever it
// returns a given boolean result. The caller must not change the result.
func (c *checker) conditional(s *summary) []resultAccess {
	c.cover(s)
	return s.onResult
}

// cover computes s.certain and s.onResult.
func (c *checker) cover(s *summary) {
	if s.coverDone {
		return
	}
	s.coverDone = true
	c.markCertainAccesses(s)

	uncertain := 0
	for i := range s.accesses {
		if s.accesses[i].uncertain {
			uncertain++
		}
	}
	if uncertain == 0 && len(s.resultUses) == 0 {
		s.certain = s.accesses
		return
	}
	// Group the conditional accesses. An access that is already certain
	// needs no group.
	known := make(map[coverKey]bool)
	early := make(map[coverKey]bool) // a conditional access possibly comes before a call of Do
	if slices.ContainsFunc(s.accesses, func(a access) bool { return len(a.beside) > 0 }) {
		for i := range s.accesses {
			if a := &s.accesses[i]; a.uncertain && len(a.beside) == 0 {
				early[keyOf(a)] = true
			}
		}
	}
	s.certain = make([]access, 0, len(s.accesses)-uncertain)
	for i := range s.accesses {
		if a := s.accesses[i]; !a.uncertain {
			known[keyOf(&a)] = true
			if early[keyOf(&a)] {
				a.beside = nil // it stands for each of them
			}
			s.certain = append(s.certain, a)
		}
	}
	if c.meter != nil {
		defer func() {
			lifted := make(map[coverKey]bool)
			for i := range s.certain {
				lifted[keyOf(&s.certain[i])] = true
			}
			for i := range s.accesses {
				if a := &s.accesses[i]; a.uncertain && !lifted[keyOf(a)] {
					c.meter.dropped(*a)
				}
			}
		}()
	}
	fn := s.fn
	// A recovered panic returns from the function on a path that the
	// control-flow graph does not show.
	if fn.Recover != nil || len(fn.Blocks) > maxCoverBlocks {
		return
	}

	type group struct {
		members []*access
		edges   []*resultAccess
		bad     bool
	}
	groups := make(map[coverKey]*group)
	var keys []coverKey
	groupOf := func(a *access) *group {
		k := keyOf(a)
		if known[k] {
			return nil
		}
		g := groups[k]
		if g == nil {
			if len(keys) == maxCoverGroups {
				return nil
			}
			g = new(group)
			groups[k] = g
			keys = append(keys, k)
		}
		// A sync.Once runs its function for one call only. The
		// deferred call of a conditional defer statement does not run
		// each time that the function returns.
		if _, deferred := a.at.(*ssa.RunDefers); deferred || a.once != nil || a.nested || a.at.Parent() != fn {
			g.bad = true
		}
		return g
	}
	for i := range s.accesses {
		if a := &s.accesses[i]; a.uncertain {
			if g := groupOf(a); g != nil {
				g.members = append(g.members, a)
			}
		}
	}
	for i := range s.resultUses {
		if g := groupOf(&s.resultUses[i].access); g != nil {
			g.edges = append(g.edges, &s.resultUses[i])
		}
	}

	results := fn.Signature.Results()
	for _, k := range keys {
		g := groups[k]
		if g.bad {
			continue
		}
		blocked := make([]bool, len(fn.Blocks))
		for _, a := range g.members {
			blocked[a.at.Block().Index] = true
		}
		// cut[b] holds the successors of block b that an access covers.
		var cut map[*ssa.BasicBlock][2]bool
		var used []*access
		for _, e := range g.edges {
			found := false
			for _, br := range branchesOn(e) {
				if cut == nil {
					cut = make(map[*ssa.BasicBlock][2]bool)
				}
				arms := cut[br.block]
				arms[br.succ] = true
				cut[br.block] = arms
				found = true
			}
			if found {
				used = append(used, &e.access)
			}
		}
		if len(g.members) == 0 && len(used) == 0 {
			continue
		}
		open, anyReturn := openReturns(fn, blocked, cut)
		if !anyReturn {
			continue
		}
		rep := c.representative(s, append(append([]*access(nil), g.members...), used...))
		if len(open) == 0 {
			s.certain = append(s.certain, rep)
			continue
		}
		// The accesses do not cover each return. They can still cover
		// each return that gives one value of a boolean result.
		for i := 0; i < results.Len(); i++ {
			if !isBool(results.At(i).Type()) {
				continue
			}
			for _, when := range []bool{true, false} {
				if returnsOnly(open, i, !when) && len(s.onResult) < maxResultUses {
					s.onResult = append(s.onResult, resultAccess{access: rep, result: i, when: when})
				}
			}
		}
	}
}

// branch is one successor of a block that ends in an if statement.
type branch struct {
	block *ssa.BasicBlock
	succ  int
}

// branchesOn returns the branches that run only after the call of e
// returned the value that e needs.
func branchesOn(e *resultAccess) []branch {
	call, ok := e.at.(*ssa.Call)
	if !ok {
		return nil
	}
	var result ssa.Value = call
	if call.Call.Signature().Results().Len() > 1 {
		result = nil
		refs := call.Referrers()
		if refs == nil {
			return nil
		}
		for _, ref := range *refs {
			if x, ok := ref.(*ssa.Extract); ok && x.Index == e.result {
				result = x
				break
			}
		}
	} else if e.result != 0 {
		return nil
	}
	if result == nil {
		return nil
	}
	var out []branch
	var visit func(v ssa.Value, when bool, depth int)
	visit = func(v ssa.Value, when bool, depth int) {
		refs := v.Referrers()
		if refs == nil || depth > 4 {
			return
		}
		for _, ref := range *refs {
			switch ref := ref.(type) {
			case *ssa.If:
				// The value is from the last run of the call, because
				// the call defines it: no later run can be between
				// the call and the branch.
				succ := 0
				if !when {
					succ = 1
				}
				// A branch with one target for both results tells
				// nothing.
				if ref.Block().Succs[0] != ref.Block().Succs[1] {
					out = append(out, branch{block: ref.Block(), succ: succ})
				}
			case *ssa.UnOp:
				if ref.Op == token.NOT {
					visit(ref, !when, depth+1)
				}
			}
		}
	}
	visit(result, e.when, 0)
	return out
}

// openReturns returns the exits that a path from the entry can reach
// without a blocked block and without a cut branch. An exit is a return
// instruction, or nil for a panic. anyReturn is false if the function has
// no return instruction at all.
func openReturns(fn *ssa.Function, blocked []bool, cut map[*ssa.BasicBlock][2]bool) (open []*ssa.Return, anyReturn bool) {
	for _, b := range fn.Blocks {
		if _, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return); ok {
			anyReturn = true
			break
		}
	}
	seen := make([]bool, len(fn.Blocks))
	stack := []*ssa.BasicBlock{fn.Blocks[0]}
	for len(stack) > 0 {
		b := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[b.Index] || blocked[b.Index] {
			continue
		}
		seen[b.Index] = true
		switch last := b.Instrs[len(b.Instrs)-1].(type) {
		case *ssa.Return:
			open = append(open, last)
		case *ssa.Panic:
			// A caller can recover the panic and go on. Then the call
			// made no access. A nil entry is an exit with no result.
			open = append(open, nil)
		}
		arms, isCut := cut[b]
		for i, succ := range b.Succs {
			if isCut && i < 2 && arms[i] {
				continue
			}
			stack = append(stack, succ)
		}
	}
	return open, anyReturn
}

// returnsOnly reports whether each instruction returns the constant
// value as result i.
func returnsOnly(returns []*ssa.Return, i int, value bool) bool {
	for _, ret := range returns {
		if ret == nil || i >= len(ret.Results) {
			return false
		}
		k, ok := ret.Results[i].(*ssa.Const)
		if !ok || k.Value == nil || k.Value.Kind() != constant.Bool || constant.BoolVal(k.Value) != value {
			return false
		}
	}
	return true
}

func isBool(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Bool
}

// representative returns one access that stands for the members of a
// group. A caller does not know which member ran. Thus the access has
// each lock that a member can hold and each order that a member can
// have: the properties that can only make a report less likely.
func (c *checker) representative(s *summary, members []*access) access {
	rep := *members[0]
	for _, m := range members {
		if c.before(m.pos, rep.pos) < 0 {
			rep = *m
		}
	}
	rep.enter = everySignal
	rep.release = 0
	rep.held = nil
	rep.splitOn = nil
	rep.beside = nil
	for _, m := range members {
		rep.enter &= m.enter & s.freeAt(m.at)
		rep.release |= m.release | s.afterAt(m.at)
		rep.held = rep.held.union(m.held)
		rep.under = cmp.Or(rep.under, m.under)
		if !maps.Equal(m.around, members[0].around) {
			rep.around = heldLocks{unknownLock: true} // the member that runs decides
		}
		rep.split = rep.split || m.split
		rep.splitOn = append(rep.splitOn, m.splitOn...)
	}
	rep.maybe = true
	rep.claimed = engine.Turn{}
	rep.uncertain = false
	return rep
}
