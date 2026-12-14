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
