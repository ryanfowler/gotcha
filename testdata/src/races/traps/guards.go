package traps

// A goroutine makes an access only in some state. The function that
// starts the goroutine sets the state first, so it can know that the
// access does not run.

type stopFlag struct {
	done bool
	n    int
}

func stateSetBeforeClosure() bool {
	w := &stopFlag{}
	w.done = true
	go func() {
		if w.done {
			return
		}
		w.done = true
	}()
	return w.done
}

func (w *stopFlag) stop() {
	if w.done {
		return
	}
	w.done = true
}

func stateSetBeforeMethod() bool {
	w := &stopFlag{}
	w.done = true
	go w.stop()
	return w.done
}

func stateSetOnParameter(w *stopFlag) bool {
	w.done = true
	go w.stop()
	return w.done
}

func stateSetInLiteral() int {
	w := &stopFlag{done: true}
	go func() {
		if !w.done {
			w.n++
		}
	}()
	return w.n
}

// The callee sets the state and starts the goroutine.
func (w *stopFlag) closeAndStop() {
	w.done = true
	go w.stop()
}

func stateSetInCallee() bool {
	w := &stopFlag{}
	w.closeAndStop()
	return w.done
}

// A method reads the state for the condition.
func (w *stopFlag) isDone() bool { return w.done }

func stateReadByMethod() int {
	w := &stopFlag{}
	w.done = true
	go func() {
		if !w.isDone() {
			w.n++
		}
	}()
	return w.n
}

// The condition of a loop reads the state. The loop can run zero times.
func stateReadByLoop() int {
	w := &stopFlag{}
	w.done = true
	go func() {
		for !w.done {
			w.n++
		}
	}()
	return w.n
}

type flagSet struct {
	byName map[string]bool
	byID   []bool
	p      *int
	n      int
}

func stateInMap() int {
	w := &flagSet{byName: map[string]bool{}}
	w.byName["done"] = true
	go func() {
		if !w.byName["done"] {
			w.n++
		}
	}()
	return w.n
}

func stateInSlice() int {
	w := &flagSet{byID: make([]bool, 1)}
	w.byID[0] = true
	go func() {
		if !w.byID[0] {
			w.n++
		}
	}()
	return w.n
}

// A callee sets the state on one path only.
func setDone(w *stopFlag, done bool) {
	if done {
		w.done = true
	}
}

func stateSetOnOnePathOfCallee() int {
	w := &stopFlag{}
	setDone(w, true)
	go func() {
		if !w.done {
			w.n++
		}
	}()
	return w.n
}

// Code without a summary gets the object and can set the state.
func stateSetByUnknownCode(set func(*stopFlag)) int {
	w := &stopFlag{}
	set(w)
	go func() {
		if !w.done {
			w.n++
		}
	}()
	return w.n
}

// A defer statement under a condition makes the access.
func stateGuardsDefer() int {
	w := &stopFlag{}
	w.done = true
	go func() {
		if !w.done {
			defer func() { w.n++ }()
		}
	}()
	return w.n
}

func stateIsNilPointer() int {
	w := &flagSet{}
	w.p = nil
	go func() {
		if w.p != nil {
			w.n++
		}
	}()
	return w.n
}

// The condition reads the state through an interface.
type doner interface{ isDone() bool }

func stateReadByInterface(d doner, w *stopFlag) int {
	w.done = true
	go func() {
		if !d.isDone() {
			w.n++
		}
	}()
	return w.n
}

// Two accesses in different blocks share one condition.
func stateGuardsTwoBlocks(x bool) int {
	w := &stopFlag{}
	w.done = true
	go func() {
		if !w.done {
			w.n++
			if x {
				w.n++
			}
		}
	}()
	return w.n
}

// The callees make more writes on some paths than a summary keeps.
type manyFlags struct {
	f00, f01, f02, f03, f04, f05, f06, f07, f08, f09 bool
	n                                                int
}

type manySets struct {
	sets [8]manyFlags
	done bool
	n    int
}

func (w *manyFlags) fill(yes bool) {
	if yes {
		w.f00, w.f01, w.f02, w.f03, w.f04 = true, true, true, true, true
		w.f05, w.f06, w.f07, w.f08, w.f09 = true, true, true, true, true
	}
}

func (m *manySets) fill(yes bool) {
	m.sets[0].fill(yes)
	m.sets[1].fill(yes)
	m.sets[2].fill(yes)
	m.sets[3].fill(yes)
	m.sets[4].fill(yes)
	m.sets[5].fill(yes)
	m.sets[6].fill(yes)
	m.sets[7].fill(yes)
	m.finish(yes)
}

func (m *manySets) finish(yes bool) {
	if yes {
		m.done = true
	}
}

func stateSetPastSummaryLimit() int {
	m := &manySets{}
	m.fill(true)
	go func() {
		if !m.done {
			m.n++
		}
	}()
	return m.n
}
