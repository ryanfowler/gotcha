package facts

// CallbackRun tells how a package runs a function that other code supplies. The zero value tells nothing.
type CallbackRun uint8

const (
	// RunKnown is set if the other properties are known. Without one of them, the function that gets the callback calls it
	// before it returns.
	RunKnown CallbackRun = 1 << iota
	// RunInGoroutine: a goroutine of the package runs the callback.
	RunInGoroutine
	// RunAgain: the package runs the callback in a loop that waits, such as a loop with a timer.
	RunAgain
	// RunForEvents: each event of a server, such as a message, has a goroutine that runs the callback. Two events can come at
	// the same time.
	RunForEvents
	// RunLocked: the package can hold a lock during the run.
	RunLocked
	// RunInTurn: the package possibly runs only one callback at a time: a goroutine runs different callbacks one after the
	// other, or a goroutine waits for the end of the callback of a different goroutine.
	RunInTurn
)

// Has reports whether r has all the properties of run.
func (r CallbackRun) Has(run CallbackRun) bool { return r&run == run }

// Then returns the run of a callback that a function runs as inner if the package runs this function as r.
func (r CallbackRun) Then(inner CallbackRun) CallbackRun {
	switch {
	case !r.Has(RunKnown) || !inner.Has(RunKnown):
		return 0
	case inner.Has(RunInGoroutine):
		return r&^(RunLocked|RunInTurn) | inner // a new goroutine holds no lock
	}
	return r | inner
}

// Both returns what the runs r and o of one callback have in common.
func (r CallbackRun) Both(o CallbackRun) CallbackRun {
	const kind = RunKnown | RunInGoroutine | RunForEvents
	if !r.Has(RunKnown) || r&kind != o&kind {
		return 0
	}
	const doubt = RunLocked | RunInTurn
	return r&o | (r|o)&doubt
}

// CallbackSlot tells how a package runs the functions that code puts in a slot: a named function type "pkg.T", a method of
// an interface "pkg.I.M", or a field of a struct "pkg.T.f".
type CallbackSlot struct {
	Slot string
	Run  CallbackRun
}

// CallbackParam tells how a function runs the function that it gets in a parameter.
type CallbackParam struct {
	Func  string // the full name of the function
	Param int    // the index of the parameter, with the receiver as 0
	Run   CallbackRun
}

// Callbacks is the package fact that tells how the functions of a package run the functions of other packages. It has only the
// known runs.
type Callbacks struct {
	Slots  []CallbackSlot
	Params []CallbackParam
}

func (*Callbacks) AFact() {}
