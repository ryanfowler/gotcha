package races

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// exclusiveUse is a call that a limit applies to.
type exclusiveUse struct {
	object ssa.Value
	limit  *engine.Limit
	// order is what the call contributes to the order of events. Only an
	// argument other than the object can contribute.
	order order
}

// exclusive returns the exclusive use of an object by a call. It knows:
//
//   - A connection of github.com/gorilla/websocket and of its copy
//     github.com/fasthttp/websocket. Two writes at the same time cause a
//     panic. Close and WriteControl can run at the same time as all methods.
//   - A stream of gRPC.
//   - An http.ResponseWriter.
//
// The libraries use locks for their own state. These locks do not order the
// calls of the program. A different implementation of such an interface can
// have a lock that does, and then the call is not an exclusive use.
func (o *orders) exclusive(instr ssa.CallInstruction) (exclusiveUse, bool) {
	common := instr.Common()
	use, ok := libraryUse(common)
	if !ok {
		return exclusiveUse{}, false
	}
	var callees []*ssa.Function
	switch {
	case common.IsInvoke():
		callees = o.prog.Callees(instr)
	case use.limit == engine.ResponseWriter:
		o.solve()
		callees = o.writers // the function calls Write of an unknown implementation
	}
	for _, callee := range callees {
		if o.synchronizes(callee) {
			return exclusiveUse{}, false
		}
	}
	return use, true
}

// synchronizes reports whether an implementation of a method orders the calls
// of the program.
func (o *orders) synchronizes(callee *ssa.Function) bool {
	if ord, local := o.local(callee); local {
		return ord != order{}
	}
	if callee.Pkg == nil {
		return false
	}
	switch callee.Pkg.Pkg.Path() {
	case "net/http", "google.golang.org/grpc":
		return false
	}
	fact, ok := o.foreignFact(callee)
	return ok && channel(fact.Acquire)&byLock != 0
}

// implementsResponseWrite reports whether fn is the method Write of a type that
// implements http.ResponseWriter.
func implementsResponseWrite(fn *ssa.Function) bool {
	recv := fn.Signature.Recv()
	if recv == nil || fn.Name() != "Write" {
		return false
	}
	methods := types.NewMethodSet(recv.Type())
	return methods.Lookup(nil, "Header") != nil && methods.Lookup(nil, "WriteHeader") != nil
}

func libraryUse(common *ssa.CallCommon) (exclusiveUse, bool) {
	object, l := engine.ExclusiveCall(common)
	if l == nil {
		return exclusiveUse{}, false
	}
	var ord order
	if callee := common.StaticCallee(); callee != nil && strings.HasPrefix(callee.String(), "io.Copy") && canSynchronize(common.Args[1].Type(), nil) {
		ord = unknownOrder // the source can wait for another goroutine
	}
	return exclusiveUse{object, l, ord}, true
}
