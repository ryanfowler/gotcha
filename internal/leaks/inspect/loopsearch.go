package inspect

import (
	"slices"

	"golang.org/x/tools/go/ssa"
)

// A LoopSearch keeps the results of a search that follows values to their origins. Each condition that changes a variable gives two ways to the
// value before it. A search that follows each way needs a time that doubles with each condition.
//
// In a loop, the search comes back to a value before it has the result for this value. It then uses a different result. The results that it
// calculates from there are only correct in this loop. Thus the LoopSearch keeps them only until it has the result for the first value of the loop.
type LoopSearch[R any] struct {
	known  map[ssa.Value]loopResult[R]
	active []ssa.Value // the values without a result, in the order of the search
	loop   ssa.Value   // see loopResult, for the result that the search calculates now
}

// loopResult is a result that is only correct while loop, an active value, has no result. loop is nil for a result that is always correct.
type loopResult[R any] struct {
	result R
	loop   ssa.Value
}

// Of returns the result of find for v. If find asks for v again, it gets inLoop.
func (s *LoopSearch[R]) Of(v ssa.Value, inLoop R, find func() R) R {
	if slices.Contains(s.active, v) {
		s.dependOn(v)
		return inLoop
	}
	known, ok := s.known[v]
	if !ok || known.loop != nil && !slices.Contains(s.active, known.loop) {
		outer := s.loop
		s.loop, s.active = nil, append(s.active, v)
		known.result = find()
		if s.active = s.active[:len(s.active)-1]; s.loop == v {
			s.loop = nil
		}
		known.loop, s.loop = s.loop, outer
		if s.known == nil {
			s.known = make(map[ssa.Value]loopResult[R])
		}
		s.known[v] = known
	}
	s.dependOn(known.loop)
	return known.result
}

// dependOn records that the current result uses inLoop for the active value v. The first active value counts. v can be nil.
func (s *LoopSearch[R]) dependOn(v ssa.Value) {
	if v != nil && (s.loop == nil || slices.Index(s.active, v) < slices.Index(s.active, s.loop)) {
		s.loop = v
	}
}
