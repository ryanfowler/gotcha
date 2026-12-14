package positives

// A call can run one of several callees. Each callee makes the access.

type tally struct {
	n    int
	last string
}

type stepper struct {
	step func(*tally)
}

func stepUp(t *tally)   { t.n++ }
func stepDown(t *tally) { t.n-- }

func newStepper(up bool) *stepper {
	if up {
		return &stepper{step: stepUp}
	}
	return &stepper{step: stepDown}
}

func (s *stepper) run(t *tally) { s.step(t) }

func fieldOfFunctions(s *stepper, t *tally) int {
	go func() { s.run(t) }()
	return t.n // want `t\.n is read here and written`
}

type sink interface {
	put(t *tally, v string)
}

type plainSink struct{}

func (plainSink) put(t *tally, v string) { t.last = v }

type countSink struct{ extra int }

func (c *countSink) put(t *tally, v string) {
	t.n++
	t.last = v
}

type writer struct {
	out sink
}

func newWriter(count bool) *writer {
	w := &writer{out: plainSink{}}
	if count {
		w.out = &countSink{}
	}
	return w
}

func (w *writer) write(t *tally, v string) { w.out.put(t, v) }

// Each sink writes t.last. Only one of them writes t.n.
func fieldOfInterface(w *writer, t *tally) string {
	go func() { w.write(t, "a") }()
	return t.last // want `t\.last is read here and written`
}
