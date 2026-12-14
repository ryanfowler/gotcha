package positives

// A call makes an access on each path, or whenever it returns a given
// result. See cover.go of the analyzer.

type growBuf struct {
	buf  []byte
	off  int
	mode int
}

// resize writes b.buf in both branches.
func (b *growBuf) resize(n int) {
	if n <= cap(b.buf) {
		b.buf = b.buf[:n]
	} else {
		b.buf = make([]byte, n)
	}
}

func bothBranchesWrite(b *growBuf) int {
	go func() { b.resize(8) }()
	return len(b.buf) // want `b\.buf is read here and written`
}

// tryGrow writes b.buf exactly when it returns true.
func (b *growBuf) tryGrow(n int) (int, bool) {
	if l := len(b.buf); n <= cap(b.buf)-l {
		b.buf = b.buf[:l+n]
		return l, true
	}
	return 0, false
}

// grow writes b.buf in the fast path and in the slow path.
func (b *growBuf) grow(n int) int {
	m, ok := b.tryGrow(n)
	if !ok {
		m = len(b.buf)
		b.buf = append(b.buf, make([]byte, n)...)
	}
	return m
}

func fastOrSlowPathWrites(b *growBuf) int {
	go func() { b.grow(8) }()
	return len(b.buf) // want `b\.buf is read here and written`
}

// growEarly returns from the fast path.
func (b *growBuf) growEarly(n int) int {
	if m, ok := b.tryGrow(n); ok {
		return m
	}
	b.buf = make([]byte, n)
	return 0
}

func fastPathReturns(b *growBuf) int {
	go func() { b.growEarly(8) }()
	return len(b.buf) // want `b\.buf is read here and written`
}

// reserve passes the result of tryGrow on.
func (b *growBuf) reserve(n int) bool {
	if _, ok := b.tryGrow(n); ok {
		return true
	}
	return false
}

func resultPassesOn(b *growBuf) int {
	go func() {
		if !b.reserve(8) {
			b.buf = nil
		}
	}()
	return len(b.buf) // want `b\.buf is read here and written`
}
