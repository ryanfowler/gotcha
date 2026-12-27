package outcome

import (
	"go/token"
	"go/types"
	"math"
	"slices"
)

// numbers is a set of integers, as ranges in order. There is a gap between two ranges. The high end math.MaxInt64 has no limit: it stands
// for this number and for each larger one, because a uint64 can be larger. No type has a number less than math.MinInt64.
//
// Each operation is exact. A set with a missing number would exclude a way that a run can take. If the set has a number too many, its
// opposite has a missing one.
type numbers []span

type span struct{ low, high int64 }

const maxSpans = 24

var allNumbers = numbers{{math.MinInt64, math.MaxInt64}}

// numbersOf returns the numbers of an integer type.
func numbersOf(t types.Type) numbers {
	basic, ok := t.Underlying().(*types.Basic)
	if !ok {
		return allNumbers
	}
	switch basic.Kind() {
	case types.Int8:
		return numbers{{math.MinInt8, math.MaxInt8}}
	case types.Int16:
		return numbers{{math.MinInt16, math.MaxInt16}}
	case types.Int32:
		return numbers{{math.MinInt32, math.MaxInt32}}
	case types.Uint8:
		return numbers{{0, math.MaxUint8}}
	case types.Uint16:
		return numbers{{0, math.MaxUint16}}
	case types.Uint32:
		return numbers{{0, math.MaxUint32}}
	case types.Uint, types.Uint64, types.Uintptr:
		return numbers{{0, math.MaxInt64}}
	}
	return allNumbers
}

// and returns the numbers that are in both sets.
func (n numbers) and(o numbers) numbers {
	var both numbers
	for _, a := range n {
		for _, b := range o {
			if low, high := max(a.low, b.low), min(a.high, b.high); low <= high {
				both = append(both, span{low, high})
			}
		}
	}
	return both
}

// others returns the numbers that are not in n.
func (n numbers) others() numbers {
	var out numbers
	next := int64(math.MinInt64)
	for _, s := range n {
		if s.low > next {
			out = append(out, span{next, s.low - 1})
		}
		if s.high == math.MaxInt64 {
			return out
		}
		next = s.high + 1
	}
	return append(out, span{next, math.MaxInt64})
}

// one returns the only number of the set.
func (n numbers) one() (int64, bool) {
	if len(n) == 1 && n[0].low == n[0].high && n[0].low < math.MaxInt64 {
		return n[0].low, true
	}
	return 0, false
}

// dividedBy returns the numbers x for which x/divisor is in n. divisor is positive. ok is false if the set cannot tell all the ends.
func (n numbers) dividedBy(divisor int64) (out numbers, ok bool) {
	for _, s := range n {
		low, high := s.low, s.high
		if low > 0 {
			if low > math.MaxInt64/divisor {
				return nil, false
			}
			low *= divisor
		} else if low < (math.MinInt64+divisor-1)/divisor {
			low = math.MinInt64
		} else {
			low = low*divisor - (divisor - 1)
		}
		switch {
		case high == math.MaxInt64:
		case high >= 0:
			if high > (math.MaxInt64-divisor)/divisor {
				return nil, false
			}
			high = high*divisor + (divisor - 1)
		case high < math.MinInt64/divisor:
			continue // no type has such a number
		default:
			high *= divisor
		}
		out = append(out, span{low, high})
	}
	return out, true
}

// compared returns the numbers x for which x op k is true. k is less than math.MaxInt64.
func compared(op token.Token, k int64) numbers {
	switch op {
	case token.EQL:
		return numbers{{k, k}}
	case token.LSS:
		if k == math.MinInt64 {
			return nil
		}
		return numbers{{math.MinInt64, k - 1}}
	case token.GTR:
		return numbers{{k + 1, math.MaxInt64}}
	}
	return nil
}

func (n numbers) equal(o numbers) bool { return slices.Equal(n, o) }
