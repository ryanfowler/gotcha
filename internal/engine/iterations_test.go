package engine

import (
	"testing"

	"golang.org/x/tools/go/ssa"
)

const iterationsSrc = `package p

import "math"

func mark() {}
func next(i int) int { return i + 1 }

func countFive() {
	for i := 0; i < 5; i++ {
		mark()
	}
}

func strideTwoLarge() {
	for i := 0; i < 10000; i += 2 {
		mark()
	}
}

func strideTwoLSS() {
	for i := 0; i < 5; i += 2 {
		mark()
	}
}

func strideTwoLEQ() {
	for i := 0; i <= 10; i += 2 {
		mark()
	}
}

func strideNegThreeGTR() {
	for i := 10; i > 0; i -= 3 {
		mark()
	}
}

func strideNegThreeGEQ() {
	for i := 10; i >= 0; i -= 3 {
		mark()
	}
}

func unknownStep() {
	for i := 0; i < 10; i = next(i) {
		mark()
	}
}

func wrongDirDown() {
	for i := 0; i < 10; i-- {
		mark()
	}
}

func wrongDirUp() {
	for i := 10; i > 0; i++ {
		mark()
	}
}

func neqWrapUp() {
	for i := 10; i != 5; i++ {
		mark()
	}
}

func neqWrapDown() {
	for i := 5; i != 10; i-- {
		mark()
	}
}

func neqStrideTwo() {
	for i := 0; i != 5; i += 2 {
		mark()
	}
}

func neqUp() {
	for i := 0; i != 5; i++ {
		mark()
	}
}

func neqDown() {
	for i := 5; i != 0; i-- {
		mark()
	}
}

func continueUnchanged(cond bool) {
	for i := 0; i < 10; {
		mark()
		if cond {
			continue
		}
		i++
	}
}

func mixedSteps(cond bool) {
	for i := 0; i < 10; {
		mark()
		if cond {
			i += 2
			continue
		}
		i++
	}
}

func overflowStrideUp() {
	for i := int64(math.MaxInt64 - 2); i < math.MaxInt64; i += 5 {
		mark()
	}
}

func overflowLEQMax() {
	for i := int64(math.MaxInt64 - 2); i <= math.MaxInt64; i++ {
		mark()
	}
}

func overflowStrideDown() {
	for i := int64(math.MinInt64 + 2); i > math.MinInt64; i -= 5 {
		mark()
	}
}

func overflowGEQMin() {
	for i := int64(math.MinInt64 + 2); i >= math.MinInt64; i-- {
		mark()
	}
}

func nearMaxNoOverflow() {
	for i := int64(math.MaxInt64 - 2); i < math.MaxInt64; i++ {
		mark()
	}
}

func nearMinNoOverflow() {
	for i := int64(math.MinInt64 + 2); i > math.MinInt64; i-- {
		mark()
	}
}

func captured() {
	for i := 0; i < 2; i++ {
		mark()
		defer func() { println(i) }()
	}
}

func capturedAndChanged(cond func() bool) {
	for i := 0; i < 1; i++ {
		if cond() {
			i--
		}
		mark()
		defer func() { println(i) }()
	}
}

func changedInLiteral(cond func() bool) {
	for i := 0; i < 1; i++ {
		func() {
			if cond() {
				i--
			}
		}()
		mark()
	}
}

func changedThroughPointer(change func(*int)) {
	for i := 0; i < 1; i++ {
		change(&i)
		mark()
	}
}

func beforeStepOverflow() {
	for i := int64(math.MaxInt64); ; {
		i++
		if i >= 10 {
			break
		}
		mark()
	}
}
`

func TestIterations(t *testing.T) {
	res := buildSSA(t, iterationsSrc)
	tests := []struct {
		fn   string
		want int
	}{
		{"countFive", 5},
		{"strideTwoLarge", 5000},
		{"strideTwoLSS", 3},
		{"strideTwoLEQ", 6},
		{"strideNegThreeGTR", 4},
		{"strideNegThreeGEQ", 4},
		{"unknownStep", Unlimited},
		{"wrongDirDown", Unlimited},
		{"wrongDirUp", Unlimited},
		{"neqWrapUp", Unlimited},
		{"neqWrapDown", Unlimited},
		{"neqStrideTwo", Unlimited},
		{"neqUp", 5},
		{"neqDown", 5},
		{"continueUnchanged", Unlimited},
		{"mixedSteps", Unlimited},
		{"overflowStrideUp", Unlimited},
		{"overflowLEQMax", Unlimited},
		{"overflowStrideDown", Unlimited},
		{"overflowGEQMin", Unlimited},
		{"nearMaxNoOverflow", 2},
		{"nearMinNoOverflow", 2},
		{"captured", 2},
		{"capturedAndChanged", Unlimited},
		{"changedInLiteral", Unlimited},
		{"changedThroughPointer", Unlimited},
		{"beforeStepOverflow", Unlimited},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			fn := srcFunc(t, res, tt.fn)
			call, ok := findInstr(fn, func(c *ssa.Call) bool {
				callee := c.Call.StaticCallee()
				return callee != nil && callee.Name() == "mark"
			})
			if !ok {
				t.Fatalf("no call to mark in %s", tt.fn)
			}
			if got := Iterations(call, nil); got != tt.want {
				t.Errorf("Iterations = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestCounterInvalidBackEdges(t *testing.T) {
	res := buildSSA(t, iterationsSrc)
	for _, name := range []string{"continueUnchanged", "mixedSteps", "unknownStep"} {
		t.Run(name, func(t *testing.T) {
			fn := srcFunc(t, res, name)
			var checked bool
			for _, b := range fn.Blocks {
				body, back := NaturalLoop(b)
				if len(back) == 0 {
					continue
				}
				for _, instr := range b.Instrs {
					phi, ok := instr.(*ssa.Phi)
					if !ok {
						continue
					}
					checked = true
					if first, step, ok := Counter(phi, b, body); ok {
						t.Errorf("Counter(%v) = (%d, %d, true), want ok=false", phi, first, step)
					}
				}
			}
			if !checked {
				t.Fatalf("no loop header phi found in %s", name)
			}
		})
	}
}
