package appendrace

// clear(s) overlaps with append into spare capacity; disjoint subslices stay silent.
func ClearOverlapsAppend() {
	s := make([]int, 4)
	go func() { _ = append(s[:1], 99) }()
	clear(s) // want `s\[1\] is written here and written`
}

func ClearPrefixDisjointFromAppend() {
	s := make([]int, 4)
	go func() { _ = append(s[:1], 99) }()
	clear(s[:1])
}

func ClearTailDisjointFromAppend() {
	s := make([]int, 4)
	go func() { _ = append(s[:1], 99) }()
	clear(s[2:])
}

// copy(dst, src) overlaps with append into spare capacity; disjoint intervals stay silent.
func CopyWriteOverlapsAppend() {
	s := make([]int, 4)
	go func() { _ = append(s[:1], 99) }()
	copy(s[1:], []int{7, 8}) // want `s\[1\] is written here and written`
}

func CopyWriteDisjointFromAppend() {
	s := make([]int, 4)
	go func() { _ = append(s[:1], 99) }()
	copy(s[:1], []int{7})
}

func CopyReadOverlapsAppend() {
	s := make([]int, 4)
	dst := make([]int, 2)
	go func() { _ = append(s[:1], 99) }()
	copy(dst, s[1:3]) // want `s\[1\] is read here and written`
}

func CopyReadDisjointFromAppend() {
	s := make([]int, 4)
	dst := make([]int, 2)
	go func() { _ = append(s[:1], 99) }()
	copy(dst, s[2:4])
}

// Chained append result keeps backing array identity when within capacity,
// and stays silent when the first append grows past capacity.
func ChainedAppendResultRacy() {
	s := make([]int, 0, 4)
	s1 := append(s, 1)
	go func() { _ = append(s1, 2) }()
	_ = append(s1, 3) // want `s\[1\] is written here and written`
}

func ChainedAppendGrownSafe() {
	s := make([]int, 0, 1)
	s1 := append(s, 1, 2) // grows to new backing array
	go func() { _ = append(s1[:0], 3) }()
	_ = append(s, 4)
}

// Arrays in struct fields: append into field array vs constant index or sibling append.
type bufHolder struct {
	data [4]int
}

func StructArrayFieldVsIndexRacy() int {
	var b bufHolder
	go func() { _ = append(b.data[:1], 9) }()
	return b.data[1] // want `bufHolder\.data\[1\] is read here and written`
}

func StructArrayFieldVsIndexSafe() int {
	var b bufHolder
	go func() { _ = append(b.data[:1], 9) }()
	return b.data[0]
}

func StructArrayFieldVsAppendRacy() {
	var b bufHolder
	go func() { _ = append(b.data[:1], 9) }()
	_ = append(b.data[:1], 8) // want `bufHolder\.data\[1\] is written here and written`
}

func (b *bufHolder) PointerRecvArrayFieldRacy() int {
	go func() { _ = append(b.data[:1], 9) }()
	return b.data[1] // want `bufHolder\.data\[1\] is read here and written`
}

// Finding 1: slice field (unknown capacity) must stay silent.
type sliceHolder struct{ data []int }

func (h *sliceHolder) addOne() { _ = append(h.data[:1], 1) }

func SliceFieldReallocatesSafe() {
	h := &sliceHolder{data: make([]int, 1)}
	go h.addOne()
	h.addOne()
}

// Finding 2: nested struct array fields must split at the final index step.
type cell struct {
	data [4]int
	x    int
}

type grid struct {
	cells [2]cell
}

func NestedArrayFieldDisjointSafe() (int, int, int) {
	var g grid
	go func() { _ = append(g.cells[0].data[:1], 9) }()
	return g.cells[0].data[0], g.cells[0].x, g.cells[1].x
}

func NestedArrayOuterAppendOverlapsInnerFieldRacy() int {
	var g grid
	go func() { _ = append(g.cells[:1], cell{}) }()
	return g.cells[1].data[2] // want `grid\.cells\[1\] is read here and written`
}

// Finding 3: helper append overflowing struct array field capacity reallocates (silent).
func wrapOverflow(s []int) { _ = append(s[1:3], 1, 2) }

func ArrayFieldOverflowReallocatesSafe() int {
	var b bufHolder
	go wrapOverflow(b.data[:])
	return b.data[3]
}

// Finding 4: distinct dynamic indices into a slice of arrays must stay silent.
func addToSlice(s []int) { _ = append(s, 1) }

func DynamicIndexArraySliceSafe(s [][4]int, i, j int) {
	go addToSlice(s[i][:1])
	addToSlice(s[j][:1])
}

// Empty clear and dynamic-length copy stay silent; clear in goroutine fires.
func EmptyClearSafe() {
	s := make([]int, 4)
	go func() { _ = append(s[:1], 99) }()
	clear(s[1:1])
}

func DynamicCopySafe(src []int) {
	s := make([]int, 4)
	go func() { _ = append(s[:1], 99) }()
	copy(s[1:], src)
}

func ClearInGoroutineRacy() {
	s := make([]int, 4)
	go func() { clear(s) }()
	_ = append(s[:1], 99) // want `s\[1\] is written here and written`
}
