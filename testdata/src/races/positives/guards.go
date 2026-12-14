package positives

// A goroutine makes an access only in some state. The function that
// starts the goroutine does not set the state, so the access can run.

type runFlag struct {
	done   bool
	byName map[string]bool
	n      int
}

func (w *runFlag) isDone() bool { return w.done }

func stateNotSetMethod(w *runFlag) int {
	go func() {
		if !w.isDone() {
			w.n++
		}
	}()
	return w.n // want `w.n is read here and written`
}

func stateNotSetLoop(w *runFlag) int {
	go func() {
		for !w.done {
			w.n++
		}
	}()
	return w.n // want `w.n is read here and written`
}

func stateNotSetMap(w *runFlag) int {
	go func() {
		if !w.byName["done"] {
			w.n++
		}
	}()
	return w.n // want `w.n is read here and written`
}

// The function sets other memory of the object.
func otherStateSet(w *runFlag) int {
	w.n = 0
	go func() {
		if !w.done {
			w.n++
		}
	}()
	return w.n // want `w.n is read here and written`
}

func (w *runFlag) reset() {
	if w.n > 10 {
		w.n = 0
	}
}

// A callee sets other memory of the object on one path.
func otherStateSetInCallee(w *runFlag) int {
	w.reset()
	go func() {
		if !w.done {
			w.n++
		}
	}()
	return w.n // want `w.n is read here and written`
}
