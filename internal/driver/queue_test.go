package driver

import (
	"testing"
	"time"

	"golang.org/x/tools/go/packages"
)

func TestReadyQueueOrderAndClose(t *testing.T) {
	q := newReadyQueue(4, 16)
	n1 := &pkgNode{height: 1, pkg: &packages.Package{CompiledGoFiles: []string{"a.go"}}}
	n2 := &pkgNode{height: 3, pkg: &packages.Package{CompiledGoFiles: []string{"a.go"}}}
	n3 := &pkgNode{height: 3, pkg: &packages.Package{CompiledGoFiles: []string{"a.go", "b.go", "c.go"}}}
	n4 := &pkgNode{height: 2, pkg: &packages.Package{CompiledGoFiles: []string{"a.go", "b.go"}}}

	for _, n := range []*pkgNode{n1, n2, n3, n4} {
		q.push(n)
	}
	wantOrder := []*pkgNode{n3, n2, n4, n1}
	for i, want := range wantOrder {
		got, w, ok := q.pop()
		if !ok || got != want {
			t.Fatalf("pop %d: got (%v, %v), want (%v, true)", i, got, ok, want)
		}
		q.release(w)
	}

	// Verify weighted concurrency blocks until enough budget is released.
	bigFiles := make([]string, 50) // weight 4
	big1 := &pkgNode{height: 5, pkg: &packages.Package{CompiledGoFiles: bigFiles}}
	big2 := &pkgNode{height: 4, pkg: &packages.Package{CompiledGoFiles: bigFiles}}
	small := &pkgNode{height: 1, pkg: &packages.Package{CompiledGoFiles: []string{"s.go"}}}
	for _, tc := range []struct {
		maxWeight  int
		wantBig    int
		canOverlap bool
	}{
		{1, 1, false},
		{2, 2, false},
		{3, 2, true},
		{4, 3, true},
	} {
		wBig := pkgWeight(big1, tc.maxWeight)
		wSmall := pkgWeight(small, tc.maxWeight)
		if wBig != tc.wantBig {
			t.Fatalf("maxWeight=%d: big weight = %d, want %d", tc.maxWeight, wBig, tc.wantBig)
		}
		if tc.maxWeight >= 2 && 2*wBig <= tc.maxWeight {
			t.Fatalf("maxWeight=%d: two big packages overlap (2*%d <= %d)", tc.maxWeight, wBig, tc.maxWeight)
		}
		if got := wBig+wSmall <= tc.maxWeight; got != tc.canOverlap {
			t.Fatalf("maxWeight=%d: small alongside big = %v, want %v", tc.maxWeight, got, tc.canOverlap)
		}
	}
	q2 := newReadyQueue(2, 6)
	q2.push(big1)
	q2.push(big2)
	got1, w1, ok1 := q2.pop()
	if !ok1 || got1 != big1 || w1 != 4 {
		t.Fatalf("first big pop: got (%v, %d, %v), want (big1, 4, true)", got1, w1, ok1)
	}
	secondPopped := make(chan *pkgNode, 1)
	go func() {
		n, w, ok := q2.pop()
		if ok {
			q2.release(w)
			secondPopped <- n
		}
	}()
	select {
	case <-secondPopped:
		t.Fatalf("second big package popped before budget was released")
	case <-time.After(15 * time.Millisecond):
	}
	q2.release(w1)
	if got2 := <-secondPopped; got2 != big2 {
		t.Fatalf("second big pop: got %v, want big2", got2)
	}

	// Verify close wakes a goroutine blocked in pop.
	done := make(chan bool, 1)
	go func() {
		_, _, ok := q.pop()
		done <- ok
	}()
	time.Sleep(10 * time.Millisecond)
	q.close()
	if ok := <-done; ok {
		t.Fatalf("expected pop after close to return ok=false")
	}
}
