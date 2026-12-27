package outcome

import (
	"go/token"
	"math"
	"slices"
)

// numbers is a set of integers, as ranges in order that do not touch. The ends math.MinInt64 and math.MaxInt64 also include the
// numbers beyond them.
type numbers []span

type span struct{ low, high int64 }

const maxSpans = 24

var allNumbers = numbers{{math.MinInt64, math.MaxInt64}}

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
	if len(n) == 1 && n[0].low == n[0].high {
		return n[0].low, true
	}
	return 0, false
}

// dividedBy returns the numbers x for which x/divisor is in n. divisor is positive.
func (n numbers) dividedBy(divisor int64) numbers {
	times := func(x, more int64) int64 {
		switch {
		case x > math.MaxInt64/divisor-1:
			return math.MaxInt64
		case x < math.MinInt64/divisor+1:
			return math.MinInt64
		}
		return x*divisor + more
	}
	var out numbers
	for _, s := range n {
		low, high := times(s.low, 0), times(s.high, divisor-1)
		if s.low <= 0 {
			low = times(s.low, 1-divisor)
		}
		if s.high < 0 {
			high = times(s.high, 0)
		}
		out = append(out, span{low, high})
	}
	return out
}

// compared returns the numbers x for which x op k is true.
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
		if k == math.MaxInt64 {
			return nil
		}
		return compared(token.LSS, k+1).others()
	}
	return nil
}

func (n numbers) equal(o numbers) bool { return slices.Equal(n, o) }
