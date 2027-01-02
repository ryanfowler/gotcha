package prooftest

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

// twoObjects returns a case with two objects of one type. The body has the lock, and returns without an unlock if its conditions are true.
// shows is "" if no two objects fulfill them.
func twoObjects(name, shows, call, body string) pathCase {
	return pathCase{name: name, rule: report.RuleMissingUnlock, shows: shows, code: `
type Box struct {
	mu    sync.Mutex
	Items []int
	On    bool
	N     int
	Boxes []*Box
}

func demo() {
	a, b := &Box{On: true, N: 5, Items: []int{1}}, &Box{}
	a.Boxes = []*Box{{N: 5}}
	for range 2 {
		` + call + `
	}
	_ = b
}

func (a *Box) turn(b *Box) { b.On = a.On }
func (a *Box) is(b *Box) bool { return a == b }

var last *Box
var lastN *int
var kept atomic.Pointer[Box]

func remember(x *Box)       { last = x }
func isLast(x *Box) bool    { return last == x }
func mustBeLast(x *Box)     { if last != x { select {} } }
func rememberN(x *int)      { lastN = x }
func isLastN(x *int) bool   { return lastN == x }
func (a *Box) size() int    { return len(a.Items) }

func (a *Box) Merge(b *Box) {
	a.mu.Lock()
` + body + `
	a.mu.Unlock()
}
`}
}

// twoObjectCases have a condition about a field of one object, and a different one about the same field of another object.
var twoObjectCases = []pathCase{
	twoObjects("objectslength", "deadlock", "a.Merge(b)", `if len(a.Items) > 0 { if len(b.Items) == 0 { return } }`),
	twoObjects("objectsflag", "deadlock", "a.Merge(b)", `if a.On && !b.On { return }`),
	twoObjects("objectsnumber", "deadlock", "a.Merge(b)", `if b == nil { return }; if a.N > 3 && b.N < 3 { return }`),
	twoObjects("objectsrange", "deadlock", "b.Merge(a)", `if len(a.Items) == 0 { for range b.Items { return } }`),
	twoObjects("objectssame", "deadlock", "a.Merge(b)", `if a.N > 3 && a.N < 9 { return }`),

	// A new object has an empty list.
	twoObjects("objectsnewlength", "", "a.Merge(b)", `if len(a.Items) > 0 { b := &Box{}; for range b.Items { return } }`),
	twoObjects("objectsnewflag", "", "a.Merge(b)", `if a.On { b := &Box{}; if b.On { return } }`),
	twoObjects("objectsoneflag", "", "a.Merge(a)", `if a.On && !a.On { return }`),
	twoObjects("objectsalias", "", "a.Merge(b)", `b = a; if a.On && !b.On { return }`),
	twoObjects("objectsrangeone", "", "b.Merge(a)", `if len(a.Items) == 0 { for range a.Items { return } }`),
	twoObjects("objectselement", "", "a.Merge(b)", `if a.Boxes[0].N > 3 { if a.Boxes[0].N < 3 { return } }`),

	// The function relates the two objects.
	twoObjects("objectscompared", "", "a.Merge(a); a.Merge(b)", `if a == b { if a.On && !b.On { return } }`),
	twoObjects("objectscomparedcall", "", "a.Merge(a); a.Merge(b)", `if a.is(b) { if a.On && !b.On { return } }`),
	// Each of two calls gets one of the objects.
	twoObjects("objectstwocalls", "", "a.Merge(a); a.Merge(b)", `remember(a); if isLast(b) { if a.On && !b.On { return } }`),
	twoObjects("objectstwocallslater", "", "a.Merge(a); a.Merge(b)", `x, y := a.On, b.On; remember(a); if isLast(b) { if x && !y { return } }`),
	twoObjects("objectstwofields", "", "a.Merge(a); a.Merge(b)", `rememberN(&a.N); if isLastN(&b.N) { if a.On && !b.On { return } }`),
	twoObjects("objectstwofieldscompared", "", "a.Merge(a); a.Merge(b)", `if &a.N == &b.N { if a.On && !b.On { return } }`),
	twoObjects("objectsatomic", "", "a.Merge(a); a.Merge(b)", `kept.Store(a); if kept.Load() == b { if a.On && !b.On { return } }`),
	twoObjects("objectsnoreturn", "", "a.Merge(a)", `remember(a); mustBeLast(b); if a.On && !b.On { return }`),
	twoObjects("objectsonecall", "deadlock", "a.Merge(b)", `if a.size() > 3 { a.N = 1 }; if a.On && !b.On { return }`),
	twoObjects("objectslocks", "deadlock", "a.Merge(b)", `b.mu.Lock(); b.mu.Unlock(); if a.On && !b.On { return }`),

	twoObjects("objectsstored", "", "a.Merge(b)", `b.On = a.On; if a.On && !b.On { return }`),
	twoObjects("objectsstoredcall", "", "a.Merge(b)", `a.turn(b); if a.On && !b.On { return }`),
	twoObjects("objectsvalues", "", "a.Merge(b)", `if a.N == b.N { if a.N > 3 && b.N < 3 { return } }`),
	twoObjects("objectsinner", "", "a.Merge(b)", `a.mu.Unlock()
	a.inner(a)
	a.mu.Lock()
	a.mu.Unlock()
}

func (a *Box) inner(b *Box) {
	a.mu.Lock()
	if a.On && !b.On { return }`),
}

// TestTwoObjects is TestPathsOccur for twoObjectCases.
func TestTwoObjects(t *testing.T) {
	t.Parallel()
	checkPaths(t, twoObjectCases)
}
