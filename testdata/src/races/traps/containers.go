package traps

import (
	"bytes"
	clist "container/list"
	"container/ring"
	"math/big"
	"strings"
	"sync"
)

func disjointConstSliceIndices(s []int) {
	var wg sync.WaitGroup
	wg.Go(func() { s[0] = 1 })
	wg.Go(func() { s[1] = 2 })
	wg.Wait()
}

func reassignedSliceNoRace() int {
	s := make([]int, 2)
	go func(x []int) { x[0] = 1 }(s)
	s = make([]int, 2)
	return s[0]
}

func copyPrefixVsTailIndex(buf, header []byte) {
	go func() { copy(buf, header) }()
	buf[8] = 1
}

func bytesReaderReadAtConcurrent() {
	r := bytes.NewReader([]byte("hello world"))
	buf1 := make([]byte, 2)
	buf2 := make([]byte, 2)
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = r.ReadAt(buf1, 0) })
	wg.Go(func() { _, _ = r.ReadAt(buf2, 2) })
	wg.Wait()
}

func stringsReaderReadAtAndLen() {
	r := strings.NewReader("hello world")
	buf := make([]byte, 2)
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = r.ReadAt(buf, 0) })
	wg.Go(func() { _ = r.Len() })
	wg.Wait()
}

type trapMapItem struct {
	n int
}

func disjointConstMapKeys() {
	m := map[string]*trapMapItem{
		"a": {n: 0},
		"b": {n: 0},
	}
	var wg sync.WaitGroup
	wg.Go(func() { m["a"].n = 1 })
	wg.Go(func() { m["b"].n = 2 })
	wg.Wait()
}

func mutatedMapUnderLockNoRace() {
	m := map[string]*trapMapItem{"a": {n: 0}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Go(func() {
		mu.Lock()
		it := m["a"]
		mu.Unlock()
		it.n = 1
	})
	mu.Lock()
	m["a"] = &trapMapItem{}
	it := m["a"]
	mu.Unlock()
	it.n = 2
	wg.Wait()
}

func bigIntConcurrentReads() {
	x := big.NewInt(42)
	y := big.NewInt(10)
	var wg sync.WaitGroup
	wg.Go(func() { _ = x.Cmp(y) })
	wg.Go(func() { _ = x.String() })
	wg.Wait()
}

func bytesReaderReadVsReadAtAndSize() {
	r := bytes.NewReader([]byte("hello world"))
	buf1 := make([]byte, 2)
	buf2 := make([]byte, 2)
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = r.Read(buf1) })
	wg.Go(func() { _, _ = r.ReadAt(buf2, 0) })
	wg.Go(func() { _ = r.Size() })
	wg.Wait()
}

func stringsReaderReadVsReadAtAndSize() {
	r := strings.NewReader("hello world")
	buf1 := make([]byte, 2)
	buf2 := make([]byte, 2)
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = r.Read(buf1) })
	wg.Go(func() { _, _ = r.ReadAt(buf2, 0) })
	wg.Go(func() { _ = r.Size() })
	wg.Wait()
}

func listLenVsMoveToFront() {
	l := clist.New()
	e := l.PushBack(1)
	l.PushBack(2)
	var wg sync.WaitGroup
	wg.Go(func() { l.MoveToFront(e) })
	wg.Go(func() { _ = l.Len() })
	wg.Wait()
}

func ringNextVsValueWrite() {
	r := ring.New(2)
	var wg sync.WaitGroup
	wg.Go(func() { _ = r.Next() })
	wg.Go(func() { r.Value = 1 })
	wg.Wait()
}

func capturedSliceRangeEarlyBreakNoRace() {
	s := make([]int, 5)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range s {
			if i == 2 {
				break
			}
			s[i] = i
		}
	})
	wg.Go(func() { s[3] = 1 })
	wg.Wait()
}

func capturedSliceForEarlyBreakNoRace() {
	s := make([]int, 5)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; i < len(s); i++ {
			if i == 2 {
				break
			}
			s[i] = i
		}
	})
	wg.Go(func() { s[3] = 1 })
	wg.Wait()
}
