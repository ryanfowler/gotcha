package appendrace

import "sync"

func Captured() {
	s := make([]int, 0, 4)
	go func() { _ = append(s, 1) }()
	_ = append(s, 2) // want `^s\[0\] is written here and written at append.go:7 in the goroutine that starts at append.go:7; no lock or synchronization orders the two accesses\. The append reuses spare capacity in the shared backing array\. Clip the destination slice before appending or synchronize the accesses\.$`
}

func add(s []int)     { _ = append(s, 1) }
func Wrapper(s []int) { add(s) }
func Argument() {
	s := make([]int, 2, 3)
	go Wrapper(s)
	add(s) // want "written"
}

func Overlapping() {
	var a [8]int
	left, right := a[1:2], a[3:3]
	go func() { _ = append(left, 1, 2) }()
	_ = append(right, 3) // want "written"
}

func Read() int {
	s := make([]int, 4)
	part := s[1:2]
	go add(part)
	return s[2] // want "written"
}

func NestedSlice() {
	s := make([]int, 4)
	go func() { _ = append(s[:2], 1) }()
	s[2] = 3 // want "written"
}

func StringBytes() {
	s := make([]byte, 0, 4)
	go func() { _ = append(s, "abc"...) }()
	_ = append(s, 1) // want "written"
}

func Siblings() {
	s := make([]int, 0, 4)
	go add(s)
	go add(s) // want "written"
}

func Clipped() {
	s := make([]int, 0, 4)
	go add(s[:0:0])
	add(s)
}

func Full() {
	s := make([]int, 2)
	go add(s)
	add(s)
}

func NeedsGrowth() {
	s := make([]int, 1, 2)
	go func() { _ = append(s, 1, 2) }()
	add(s)
}

func Separate() {
	s, t := make([]int, 0, 4), make([]int, 0, 4)
	go add(s)
	add(t)
}

func Disjoint() {
	var a [8]int
	go add(a[:2])
	add(a[3:3])
}

func Empty() {
	s := make([]int, 0, 4)
	go func() { _ = append(s, []int{}...) }()
	add(s)
}

func Prefix() int {
	s := make([]int, 2, 4)
	go add(s)
	return s[1]
}

func Unknown(s []int) {
	go add(s)
	add(s)
}

func ZeroSize() {
	s := make([]struct{}, 0, 4)
	go func() { _ = append(s, struct{}{}) }()
	_ = append(s, struct{}{})
}

func Joined() {
	s := make([]int, 0, 4)
	done := make(chan struct{})
	go func() { add(s); close(done) }()
	<-done
	add(s)
}

func Locked() {
	s := make([]int, 0, 4)
	var mu sync.Mutex
	go func() { mu.Lock(); add(s); mu.Unlock() }()
	mu.Lock()
	add(s)
	mu.Unlock()
}

func Clone() {
	s := make([]int, 1, 4)
	t := append([]int(nil), s...)
	go add(t)
	add(s)
}

func Spread() {
	s := make([]int, 0, 4)
	values := []int{1, 2}
	go func() { _ = append(s, values...) }()
	_ = append(s[1:1], 3) // want "written"
}

func UnknownCount(values []int) {
	s := make([]int, 0, 4)
	go func() { _ = append(s, values...) }()
	add(s)
}

func First() {
	s := make([]int, 0, 4)
	for range 3 {
		go add(s) // want "append reuses"
	}
}
func Second() {
	s := make([]int, 0, 4)
	for range 3 {
		go add(s) // want "append reuses"
	}
}
func PerIteration() {
	for range 3 {
		s := make([]int, 0, 4)
		go add(s)
	}
}

type item struct {
	a int
	b [2]int
}

func Field() int {
	s := make([]item, 4)
	go func() { _ = append(s[:2], item{}) }()
	return s[2].a // want "append reuses"
}
func ArrayField() {
	s := make([]item, 4)
	go func() { _ = append(s[:2], item{}) }()
	s[2].b[1] = 3 // want "append reuses"
}
func wrap(s []int) { _ = append(s[1:2], 1) }
func Reslice() {
	s := make([]int, 4)
	go wrap(s)
	s[2] = 3 // want "append reuses"
}
func ResliceOffset() {
	s := make([]int, 5)
	go wrap(s[1:])
	s[2] = 3
	s[3] = 4 // want "append reuses"
}
func cropped(s []int) { _ = append(s[1:2:2], 1) }
func ClippedHelper() {
	s := make([]int, 4)
	go cropped(s)
	s[2] = 3
}

var G [8]int

func Global() {
	go add(G[:2])
	G[2] = 1 // want "G.*append reuses"
}
func OneLock() {
	s := make([]int, 0, 4)
	var mu sync.Mutex
	go func() { mu.Lock(); add(s); mu.Unlock() }()
	add(s) // want "append reuses"
}
func Once() {
	s := make([]int, 0, 4)
	var once sync.Once
	f := func() { add(s) }
	go once.Do(f)
	once.Do(f)
}
func CapacityGuard() {
	s := make([]int, 0, 4)
	go add(s)
	if len(s) == cap(s) {
		add(s)
	}
}

// The only assignment to the captured variable makes the slice from the
// variable itself. The search for the array must stop.

func PrependInGoroutine() []int {
	var s []int
	done := make(chan bool)
	go func() {
		s = append([]int{1}, s...)
		close(done)
	}()
	<-done
	return s
}

func SameLengthInGoroutine() []int {
	var s []int
	done := make(chan bool)
	go func() {
		s = make([]int, len(s[:1]))
		close(done)
	}()
	<-done
	return append(s, 1)
}
