package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// A function that returns only for a sufficient length shows the length of its argument.
func TestIndexAfterCheckInFunction(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleIndexPastCheck, `package p

import (
	"log"
	"os"
)

var strict = os.Getenv("STRICT") != ""

func requireThree(s []int) {
	if len(s) < 3 {
		panic("too short")
	}
}

func requireIndirect(s []int) { requireThree(s) }

func requireFatal(s []int) {
	if !(len(s) >= 3) {
		log.Fatal("too short")
	}
}

func requireText(s string) {
	if len(s) < 3 {
		panic("too short")
	}
}

func requireCap(s []int) {
	if cap(s) < 3 {
		panic("too small")
	}
}

func requireGeneric[T any](s []T) {
	if len(s) < 3 {
		panic("too short")
	}
}

type checker struct{}

func (checker) require(n int, s []int) {
	if len(s) != 3 {
		panic("wrong length")
	}
}

func requireCaptured(s []int) {
	defer func() { println(len(s)) }()
	if len(s) < 3 {
		panic("too short")
	}
}

func requireSometimes(s []int) {
	if !strict {
		return
	}
	if len(s) < 3 {
		panic("too short")
	}
}

func requireRecovered(s []int) {
	defer func() { recover() }()
	if len(s) < 3 {
		panic("too short")
	}
}

func requireRecoveredInLoop(s []int, all func(func(int) bool)) {
	for range all {
		defer func() { recover() }()
	}
	if len(s) < 3 {
		panic("too short")
	}
}

func requireWithCallback(s []int, done func()) {
	defer done()
	if len(s) < 3 {
		panic("too short")
	}
}

func requireReassigned(s []int) {
	s = append(s, 1)
	if len(s) < 3 {
		panic("too short")
	}
}

func requireReplaced(s []int) {
	defer func() { println(len(s)) }()
	s = append(s, 1)
	if len(s) < 3 {
		panic("too short")
	}
}

func requireRecursive(s []int, n int) {
	if n > 0 {
		requireRecursive(s, n-1)
	}
}

func Good(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireThree(s)
	return s[2]
}

func GoodIndirect(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireIndirect(s)
	return s[2]
}

func GoodFatal(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireFatal(s)
	return s[2]
}

func GoodText(s string) byte {
	if len(s) < 2 {
		return 0
	}
	requireText(s)
	return s[2]
}

func GoodGeneric(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireGeneric(s)
	return s[2]
}

func GoodMethod(c checker, s []int) int {
	if len(s) < 2 {
		return 0
	}
	c.require(1, s)
	return s[2]
}

func GoodCaptured(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireCaptured(s)
	return s[2]
}

type object struct{ list []int }

func GoodField(o *object) int {
	if len(o.list) < 2 {
		return 0
	}
	requireThree(o.list)
	return o.list[2]
}

func GoodCap(s []int) []int {
	if len(s) < 2 {
		return nil
	}
	requireCap(s)
	return s[:3]
}

func BadCap(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireCap(s)
	return s[2] // want "at least 2, so the index 2 can be out of range"
}

func BadCapRest(s []int) []int {
	if len(s) < 2 {
		return nil
	}
	requireCap(s)
	return s[3:] // want "at least 2, so the limit 3 of the slice expression can be out of range"
}

func BadLarger(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireThree(s)
	return s[3] // want "the index 3 can be out of range"
}

func BadSometimes(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireSometimes(s)
	return s[2] // want "the index 2 can be out of range"
}

func BadRecovered(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireRecovered(s)
	return s[2] // want "the index 2 can be out of range"
}

func BadRecoveredInLoop(s []int, all func(func(int) bool)) int {
	if len(s) < 2 {
		return 0
	}
	requireRecoveredInLoop(s, all)
	return s[2] // want "the index 2 can be out of range"
}

func BadCallback(s []int, done func()) int {
	if len(s) < 2 {
		return 0
	}
	requireWithCallback(s, done)
	return s[2] // want "the index 2 can be out of range"
}

func BadReassigned(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireReassigned(s)
	return s[2] // want "the index 2 can be out of range"
}

func BadReplaced(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireReplaced(s)
	return s[2] // want "the index 2 can be out of range"
}

func BadRecursive(s []int) int {
	if len(s) < 2 {
		return 0
	}
	requireRecursive(s, 2)
	return s[2] // want "the index 2 can be out of range"
}

func BadOtherList(s, other []int) int {
	if len(s) < 2 {
		return 0
	}
	requireThree(other)
	return s[2] // want "the index 2 can be out of range"
}

func BadOtherObject(a, b *object) int {
	if len(a.list) < 2 {
		return 0
	}
	requireThree(b.list)
	return a.list[2] // want "the index 2 can be out of range"
}

func BadListBefore(s []int) int {
	requireThree(s)
	s = s[1:]
	if len(s) < 1 {
		return 0
	}
	return s[2] // want "the index 2 can be out of range"
}

func BadBranch(s []int, check bool) int {
	if len(s) < 2 {
		return 0
	}
	if check {
		requireThree(s)
	}
	return s[2] // want "the index 2 can be out of range"
}

func BadGo(s []int) int {
	if len(s) < 2 {
		return 0
	}
	defer requireThree(s)
	go requireThree(s)
	return s[2] // want "the index 2 can be out of range"
}

func BadUnknown(s []int, require func([]int)) int {
	if len(s) < 2 {
		return 0
	}
	require(s)
	return s[2] // want "the index 2 can be out of range"
}
`)
}

// A function shows the length and the capacity of its result.
func TestIndexOfMadeList(t *testing.T) {
	t.Parallel()
	runRule(t, report.RuleIndexPastCheck, `package p

func Buffer() []int { return make([]int, 2, 4) }

func Indirect() []int { return Buffer() }

func Three() []int { return make([]int, 3) }

func Pair() ([]int, error) { return make([]int, 2, 4), nil }

func Either(small bool) []int {
	if small {
		return make([]int, 2)
	}
	return make([]int, 2, 4)
}

func Joined(small bool) []int {
	s := make([]int, 2, 8)
	if small {
		s = make([]int, 3, 4)
	}
	return s
}

func Part() []int { return Buffer()[1:] }

func Limited() []int { return Buffer()[:2:3] }

func Sized(n int) []int { return make([]int, n, 4) }

func Unknown(n int) []int { return make([]int, 2, n) }

func Checked(s []int) []int {
	if len(s) < 3 {
		panic("too short")
	}
	return s
}

func Named(fail bool) (s []int) {
	defer func() { println("done") }()
	s = make([]int, 2, 4)
	return s
}

func Changed() (s []int) {
	defer func() { s = s[:2:2] }()
	return make([]int, 2, 4)
}

func Recovered(f func()) []int {
	defer func() { recover() }()
	f()
	return make([]int, 2, 4)
}

func FromLoop(all func(func(int) bool)) []int {
	for range all {
		return make([]int, 2)
	}
	return make([]int, 2, 4)
}

func Recursive(n int) []int {
	if n == 0 {
		return make([]int, 2, 4)
	}
	return Recursive(n - 1)[:2:2]
}

func Good() []int {
	s := Buffer()
	if len(s) < 2 {
		return nil
	}
	return s[:3]
}

func GoodIndirect() []int {
	s := Indirect()
	if len(s) < 2 {
		return nil
	}
	return s[:4]
}

func GoodThree() int {
	s := Three()
	if len(s) < 2 {
		return 0
	}
	return s[2]
}

func GoodPair() []int {
	s, err := Pair()
	if err != nil || len(s) < 2 {
		return nil
	}
	return s[:3]
}

func GoodJoined(small bool) []int {
	s := Joined(small)
	if len(s) < 2 {
		return nil
	}
	return s[:4]
}

func GoodPart() []int {
	s := Part()
	if len(s) < 1 {
		return nil
	}
	return s[:3]
}

func GoodSized(n int) []int {
	s := Sized(n)
	if len(s) < 2 {
		return nil
	}
	return s[:3]
}

func GoodChecked(list []int) int {
	s := Checked(list)
	if len(s) < 2 {
		return 0
	}
	return s[2]
}

func GoodNamed() []int {
	s := Named(true)
	if len(s) < 2 {
		return nil
	}
	return s[:3]
}

func GoodCaptured() []int {
	s := Buffer()
	defer func() { println(len(s)) }()
	if len(s) < 2 {
		return nil
	}
	return s[:3]
}

func GoodMax() []int {
	s := Buffer()
	if len(s) < 2 {
		return nil
	}
	return s[:3:4]
}

func BadMax() []int {
	s := Buffer()
	if len(s) < 2 {
		return nil
	}
	return s[:3:5] // want "the limit 3 of the slice expression can be out of range"
}

// The capacity does not permit an index after the length.
func BadIndex() int {
	s := Buffer()
	if len(s) < 2 {
		return 0
	}
	return s[2] // want "at least 2, so the index 2 can be out of range"
}

// A slice expression without an upper limit uses the length.
func BadRest() []int {
	s := Buffer()
	if len(s) < 2 {
		return nil
	}
	return s[3:] // want "at least 2, so the limit 3 of the slice expression can be out of range"
}

func BadLarger() []int {
	s := Buffer()
	if len(s) < 2 {
		return nil
	}
	return s[:5] // want "the limit 5 of the slice expression can be out of range"
}

func BadEither(small bool) []int {
	s := Either(small)
	if len(s) < 2 {
		return nil
	}
	return s[:3] // want "the limit 3 of the slice expression can be out of range"
}

func BadJoined(small bool) []int {
	s := Joined(small)
	if len(s) < 2 {
		return nil
	}
	return s[:5] // want "the limit 5 of the slice expression can be out of range"
}

func BadPart() []int {
	s := Part()
	if len(s) < 1 {
		return nil
	}
	return s[:4] // want "the limit 4 of the slice expression can be out of range"
}

func BadLimited() []int {
	s := Limited()
	if len(s) < 2 {
		return nil
	}
	return s[:4] // want "the limit 4 of the slice expression can be out of range"
}

func BadUnknown(n int) []int {
	s := Unknown(n)
	if len(s) < 2 {
		return nil
	}
	return s[:3] // want "the limit 3 of the slice expression can be out of range"
}

func BadChanged() []int {
	s := Changed()
	if len(s) < 2 {
		return nil
	}
	return s[:3] // want "the limit 3 of the slice expression can be out of range"
}

func BadRecovered(f func()) []int {
	s := Recovered(f)
	if len(s) < 2 {
		return nil
	}
	return s[:3] // want "the limit 3 of the slice expression can be out of range"
}

func BadFromLoop(all func(func(int) bool)) []int {
	s := FromLoop(all)
	if len(s) < 2 {
		return nil
	}
	return s[:3] // want "the limit 3 of the slice expression can be out of range"
}

func BadRecursive() []int {
	s := Recursive(1)
	if len(s) < 2 {
		return nil
	}
	return s[:3] // want "the limit 3 of the slice expression can be out of range"
}

func BadReassigned(list []int) []int {
	s := Buffer()
	s = list
	if len(s) < 2 {
		return nil
	}
	return s[:3] // want "the limit 3 of the slice expression can be out of range"
}
`)
}
