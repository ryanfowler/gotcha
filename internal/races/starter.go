package races

import "github.com/ryanfowler/gotcha/internal/engine"

// starter tells what starts the goroutines of a spawn. It decides beside
// which other code the goroutines can run. The checks ask the questions
// below; they do not compare a starter with a constant, except to choose
// the words of a report.
type starter uint8

const (
	// byGoStatement is a go statement, or a call that works like one,
	// such as (*sync.WaitGroup).Go. One goroutine starts at that point of
	// the function.
	byGoStatement starter = iota
	// byParallelSubtest is a t.Run whose function always calls
	// t.Parallel. The subtest pauses until the parent test returns. Then
	// it runs beside the other parallel subtests.
	byParallelSubtest
	// byRunParallel is (*testing.B).RunParallel. It runs the function in
	// several goroutines and waits for all of them.
	byRunParallel
	// byHTTPHandler is the registration of an HTTP handler. The server
	// runs the function once for each request, at any later time.
	byHTTPHandler
)

// besideParent reports whether the goroutines can run beside the code
// of the function that starts them.
func (k starter) besideParent() bool { return k == byGoStatement }

// several reports whether one start runs the function in more than one
// goroutine at the same time.
func (k starter) several() bool { return k == byRunParallel || k == byHTTPHandler }

// joined reports whether all the goroutines end before the instruction
// that starts them returns. No later start can run beside them.
func (k starter) joined() bool { return k == byRunParallel }

// onEvent reports whether an event outside the program starts the
// goroutines, such as a request. The flow of the function does not order
// such goroutines. Two starts can run at the same time only if they
// have the same scope; see spawn.scope.
func (k starter) onEvent() bool { return k == byHTTPHandler }

// movedScope returns the scope of g from the view of a caller.
//
// A caller pairs two handlers only with evidence that their ServeMux
// serves requests at the same time. http.DefaultServeMux is such
// evidence, and so is a ServeMux that the caller makes and gives directly
// to a server. For any other ServeMux, such as a parameter or a field,
// the scope is not known: code that the caller does not see can put a
// handler around the ServeMux that lets one request run at a time.
func movedScope(g spawn, move func(engine.Location) (engine.Location, bool)) (engine.Location, bool) {
	if !g.scoped || g.scope.Root == nil {
		return g.scope, g.scoped
	}
	scope, ok := move(g.scope)
	if !ok || scope.Path != "" {
		return engine.Location{}, false
	}
	if mux, local := resolveLocalServeMux(scope.Root); !local || !localMuxRunsConcurrently(mux) {
		return engine.Location{}, false
	}
	return scope, true
}
