package traps

// The calls below can run one of several callees. One callee does not
// make the access.

type score struct {
	n    int
	last string
}

type scorer interface {
	put(s *score, v string)
}

type lastScorer struct{}

func (lastScorer) put(s *score, v string) { s.last = v }

type countScorer struct{}

func (countScorer) put(s *score, v string) { s.n++ }

type board struct {
	out scorer
}

func newBoard(count bool) *board {
	if count {
		return &board{out: countScorer{}}
	}
	return &board{out: lastScorer{}}
}

func (b *board) write(s *score, v string) { b.out.put(s, v) }

// Only one of the two callees writes s.n.
func oneCalleeWrites(b *board, s *score) int {
	go func() { b.write(s, "a") }()
	return s.n
}

func bump(s *score) { s.n++ }

// One of the two callees is a function literal that does nothing.
type closureBoard struct {
	step func(*score)
}

func newClosureBoard(skip bool) *closureBoard {
	if skip {
		return &closureBoard{step: func(*score) {}}
	}
	return &closureBoard{step: bump}
}

func (b *closureBoard) run(s *score) { b.step(s) }

func closureCallee(b *closureBoard, s *score) int {
	go func() { b.run(s) }()
	return s.n
}
