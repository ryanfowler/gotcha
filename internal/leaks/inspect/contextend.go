package inspect

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file tells what the end of a context releases, and when the context ends. The end of the context of an HTTP request closes the
// connection of the response. database/sql closes the result set of a query, and rolls back a transaction, when their context ends. But a
// sql.Conn and a sql.Stmt stay open: they use their context only while the code gets them. The transactions of pgx also stay open.

// contextLife tells when the context of an acquisition ends, if the function did not end it on the path.
type contextLife int

const (
	neverEnds     contextLife = iota // nothing ends the context
	possiblyEnds                     // the code does not show each end of the context
	endsAfterLoop                    // the context ends when the function returns, but the function gets a new value again and again before
	endsAtReturn                     // the context ends when the function returns
)

// contextEnd is what the code of a function shows about the end of a context.
type contextEnd struct {
	ends     []ssa.Instruction // after these, the context has ended: calls and deferred calls of the cancel function, and receives from Done
	ended    []Edge            // the context has also ended after these steps
	atReturn bool              // the context ends when the function returns, because it is the one of a request to a server
	open     []ssa.Value       // the values that can end the context in a way that the code does not show
}

// endWithContext adds the ends of ctx, a context whose end releases the value of a, to a. The other actions of a must be known. If the only
// open question is the context that the function gets in a parameter, given is this parameter.
func (c *Checker) endWithContext(a *Acquisition, ctx ssa.Value) (life contextLife, given *ssa.Parameter) {
	s := contextSearch{c: c, fn: a.Call.Parent(), seen: make(map[ssa.Value]bool)}
	s.follow(ctx)
	a.Nothing = append(a.Nothing, s.ended...)
	atReturn, conditional := s.atReturn, false
	var later []ssa.Instruction // the deferred calls after the call of a
	for _, end := range s.ends {
		_, deferred := end.(*ssa.Defer)
		switch {
		case !deferred:
			a.AddRelease(end, nil)
		case engine.Dominates(end, a.Call):
			atReturn = true
		default:
			later = append(later, end)
			conditional = conditional || engine.MayPrecede(end, a.Call, nil)
		}
	}
	switch {
	case (atReturn || len(later) > 0) && a.Accumulates():
		return endsAfterLoop, nil
	case atReturn:
		return endsAtReturn, nil
	case conditional:
		return possiblyEnds, nil
	}
	for _, end := range later {
		a.AddRelease(end, nil)
	}
	if len(s.open) == 0 {
		return neverEnds, nil
	}
	if p, ok := s.open[0].(*ssa.Parameter); ok && len(s.open) == 1 && p.Parent() == s.fn && len(s.ends) == 0 {
		given = p
	}
	return possiblyEnds, given
}

// contextSearch follows a context to the contexts from which the code makes it. The end of each one is an end of the context.
type contextSearch struct {
	c    *Checker
	fn   *ssa.Function // the function whose instructions count
	seen map[ssa.Value]bool
	contextEnd
}

func (s *contextSearch) follow(ctx ssa.Value) {
	ctx = engine.Origin(ctx)
	if s.seen[ctx] {
		return
	}
	s.seen[ctx] = true
	s.examine(ctx)
	values, known := s.c.Prog.ValuesOf(ctx)
	switch x := ctx.(type) {
	case *ssa.Const:
		return // a nil context causes a panic
	case *ssa.Phi:
		values, known = x.Edges, true
	case *ssa.Call:
		switch {
		case IsContextFunc(x, "Background", "TODO", "WithoutCancel"):
			return
		case IsContextFunc(x, "WithValue"):
			s.follow(x.Call.Args[0])
			return
		case engine.SSAFuncIs(x.Call.StaticCallee(), "(*net/http.Request).Context"):
			s.atReturn = s.atReturn || s.isServerRequest(x.Call.Args[0])
		}
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		if !ok || x.Index != 0 {
			break
		}
		onlyCancel := IsContextFunc(call, "WithCancel", "WithCancelCause")
		if !onlyCancel && !IsContextFunc(call, "WithTimeout", "WithTimeoutCause", "WithDeadline", "WithDeadlineCause") &&
			!engine.SSAFuncIs(call.Call.StaticCallee(), "os/signal.NotifyContext") {
			break // the function that a different function gives possibly does not cancel the context
		}
		for _, ref := range *call.Referrers() {
			if cancel, ok := ref.(*ssa.Extract); ok && cancel.Index == 1 {
				s.cancel(cancel)
			}
		}
		s.follow(call.Call.Args[0])
		if onlyCancel {
			return
		}
	}
	if !known || !s.neverEnd(values) {
		s.open = append(s.open, ctx)
	}
}

// neverEnd reports whether none of the contexts ends.
func (s *contextSearch) neverEnd(contexts []ssa.Value) bool {
	return !slices.ContainsFunc(contexts, func(ctx ssa.Value) bool {
		one := contextSearch{c: s.c, fn: s.fn, seen: s.seen}
		one.follow(ctx)
		return one.atReturn || len(one.ends) > 0 || len(one.open) > 0
	})
}

// isServerRequest reports whether v is the request of an HTTP handler, or a copy with a context that ends with it. The server ends the
// context when the handler returns. Each direct call of the handler in the package must also give it such a request.
func (s *contextSearch) isServerRequest(v ssa.Value) bool {
	v = engine.Origin(v)
	if s.seen[v] {
		return true
	}
	s.seen[v] = true
	switch x := v.(type) {
	case *ssa.Call:
		if engine.SSAFuncIs(x.Call.StaticCallee(), "(*net/http.Request).WithContext", "(*net/http.Request).Clone") {
			of := contextSearch{c: s.c, fn: x.Parent(), seen: s.seen}
			of.follow(x.Call.Args[1])
			return of.atReturn
		}
	case *ssa.Parameter:
		given, _ := s.c.Prog.ValuesOf(x)
		return slices.ContainsFunc(x.Parent().Params, func(other *ssa.Parameter) bool {
			return engine.TypeIs(types.Unalias(other.Type()), "net/http.ResponseWriter")
		}) && !slices.ContainsFunc(given, func(v ssa.Value) bool { return !s.isServerRequest(v) })
	}
	return false
}

// cancel adds the calls of the cancel function v. Each use of v must be one of the known forms.
func (s *contextSearch) cancel(v ssa.Value) {
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			continue
		case *ssa.Call, *ssa.Defer:
			if ref.(ssa.CallInstruction).Common().Value == v && ref.Parent() == s.fn {
				s.ends = append(s.ends, ref)
				continue
			}
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			if !ok {
				break
			}
			if sole, ok := engine.SoleValue(variable); ok && sole == v {
				s.cancelIn(variable, v)
				continue
			}
		}
		s.open = append(s.open, v)
	}
}

// cancelIn adds the calls of the cancel function v that variable keeps.
func (s *contextSearch) cancelIn(variable *ssa.Alloc, v ssa.Value) {
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.Store:
			continue
		case *ssa.UnOp:
			s.cancel(x)
			continue
		case *ssa.MakeClosure:
			call := SoleCallOf(x)
			_, starts := call.(*ssa.Go)
			literal := x.Fn.(*ssa.Function)
			if call != nil && !starts && call.Parent() == s.fn && alwaysCalls(literal, literal.FreeVars[slices.Index(x.Bindings, ssa.Value(variable))]) {
				s.ends = append(s.ends, call)
				continue
			}
		}
		s.open = append(s.open, v)
	}
}

// alwaysCalls reports whether literal only calls the function in the captured variable, and does this each time.
func alwaysCalls(literal *ssa.Function, captured ssa.Value) bool {
	always := false
	for _, ref := range *captured.Referrers() {
		load, ok := ref.(*ssa.UnOp)
		if !ok {
			return false
		}
		for _, use := range *load.Referrers() {
			call, ok := use.(ssa.CallInstruction)
			if _, starts := use.(*ssa.Go); !ok || starts || call.Common().Value != load {
				return false
			}
			always = always || closureAlwaysReaches(literal, call.Block(), load)
		}
	}
	return always
}

// examine adds the places where the function learns that ctx has ended.
func (s *contextSearch) examine(ctx ssa.Value) {
	engine.AnyInstr(s.fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		switch {
		case call.Call.IsInvoke() && call.Call.Method.Name() == "Err" && engine.Origin(call.Call.Value) == ctx,
			IsContextFunc(call, "Cause") && engine.Origin(call.Call.Args[0]) == ctx:
			s.ended = append(s.ended, FailedEdges(call)...)
		case call.Call.IsInvoke() && call.Call.Method.Name() == "Done" && engine.Origin(call.Call.Value) == ctx:
			s.receives(call)
		}
		return false
	})
}

// receives adds the places after a receive from done, the channel of a context.
func (s *contextSearch) receives(done *ssa.Call) {
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			if receive, ok := instr.(*ssa.UnOp); ok && receive.Op == token.ARROW && engine.Origin(receive.X) == done {
				s.ends = append(s.ends, receive)
			}
		}
		for _, succ := range b.Succs {
			if state := engine.SelectedCase(b, succ); state != nil && engine.Origin(state.Chan) == done {
				s.ended = append(s.ended, Edge{b, succ})
			}
		}
	}
}

// The conditions about the context of a result set or of a transaction that the code does not always show.
const (
	doubtRowsEnd = "No context or transaction of the query ends soon after the function returns: this end closes the result set."
	doubtTxEnd   = "The context of the transaction does not end soon after the function returns: this end rolls back the transaction."
	doubtGetLoop = "The loop gets many: their contexts end only when the function returns."
)

// InspectContext adds the ends of the context that releases a, the result set or the transaction r, to a. The other actions of a must be known.
// a.Assumes then has the conditions about the context that the code does not show. Another resource needs no context.
func (c *Checker) InspectContext(a *Acquisition, r *Resource) {
	if r != Rows && r != Transaction && r != gormTransaction {
		return
	}
	ctx, onlyContext := c.contextOf(&a.Call.Call)
	life := neverEnds
	if ctx != nil {
		life, a.given = c.endWithContext(a, ctx)
	}
	if !onlyContext {
		a.given = nil
		life = max(life, possiblyEnds)
	}
	switch life {
	case endsAtReturn:
		a.Ended = true
	case endsAfterLoop:
		a.Assumes = append(a.Assumes, doubtGetLoop)
	case possiblyEnds:
		if r == Rows {
			a.Assumes = append(a.Assumes, doubtRowsEnd)
		} else {
			a.Assumes = append(a.Assumes, doubtTxEnd)
		}
	}
}

// contextOf returns the context whose end releases the result set or the transaction that call gives, or nil if there is none. onlyContext is
// false if a different context or a transaction possibly releases it too.
func (c *Checker) contextOf(call *ssa.CallCommon) (ctx ssa.Value, onlyContext bool) {
	callee := call.StaticCallee()
	if _, direct := Acquirers.Of(callee); !direct {
		h := c.HelperOf(callee)
		switch {
		case h == nil || h.context == contextUnknown:
			return nil, false
		case h.context == contextNone:
			return nil, true
		}
		return call.Args[h.context-1], true
	}
	switch path := packagePath(callee); path {
	case "gorm.io/gorm":
		ctx = gormContext(call.Args[0])
		return ctx, ctx != nil
	case "database/sql", "github.com/jmoiron/sqlx", "github.com/jinzhu/gorm":
	default:
		return nil, true // see the comment of this file about pgx
	}
	// Without a context, these functions use context.Background().
	if i := slices.IndexFunc(call.Args, func(arg ssa.Value) bool { return engine.TypeIs(types.Unalias(arg.Type()), "context.Context") }); i >= 0 {
		ctx = call.Args[i]
	}
	isStatement := engine.PointsTo(call.Args[0].Type(), "database/sql.Stmt")
	return ctx, !isStatement || c.isDatabaseStatement(call.Args[0], make(map[ssa.Value]bool))
}

// gormContext returns the context of the *gorm.DB db, or nil if the code does not show it. Each method for a query keeps the context.
func gormContext(db ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		call, ok := engine.Origin(db).(*ssa.Call)
		if !ok || call.Call.IsInvoke() || packagePath(call.Call.StaticCallee()) != "gorm.io/gorm" || call.Call.StaticCallee().Signature.Recv() == nil {
			return nil
		}
		switch call.Call.StaticCallee().Name() {
		case "WithContext":
			return call.Call.Args[1]
		case "Session", "Scopes": // these can set a context
			return nil
		}
		db = call.Call.Args[0]
	}
	return nil
}

// isDatabaseStatement reports whether the statement v belongs to a database or a connection, and not to a transaction. The end of the
// transaction closes the result sets of its statements.
func (c *Checker) isDatabaseStatement(v ssa.Value, seen map[ssa.Value]bool) bool {
	v = engine.Origin(v)
	if seen[v] || engine.IsNilConst(v) {
		return true
	}
	seen[v] = true
	values, known := c.Prog.ValuesOf(v)
	switch x := v.(type) {
	case *ssa.Extract:
		call, ok := x.Tuple.(*ssa.Call)
		return ok && engine.SSAFuncIs(call.Call.StaticCallee(), "(*database/sql.DB).Prepare", "(*database/sql.DB).PrepareContext", "(*database/sql.Conn).PrepareContext")
	case *ssa.Lookup:
		values, known = c.valuesInMap(x.X)
	}
	return known && !slices.ContainsFunc(values, func(v ssa.Value) bool { return !c.isDatabaseStatement(v, seen) })
}

// valuesInMap returns each value that the code puts into the map m, which a field or a package variable keeps. known is false if other code
// can also have the map.
func (c *Checker) valuesInMap(m ssa.Value) (values []ssa.Value, known bool) {
	load, ok := m.(*ssa.UnOp)
	if !ok {
		return nil, false
	}
	maps, known := c.Prog.ValuesOf(load) // and the loads of the variable
	if !known || slices.ContainsFunc(maps, func(v ssa.Value) bool { _, isNew := v.(*ssa.MakeMap); return !isNew && !engine.IsNilConst(v) }) {
		return nil, false
	}
	maps = slices.DeleteFunc(slices.Clone(maps), engine.IsNilConst)
	for _, fn := range c.FuncsAndInit() {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			if other, ok := instr.(*ssa.UnOp); ok && other.Op == token.MUL && SameStorage(other.X, load.X) {
				maps = append(maps, other)
			}
			return false
		})
	}
	for _, v := range maps {
		for _, ref := range *v.Referrers() {
			switch x := ref.(type) {
			case *ssa.DebugRef, *ssa.Lookup, *ssa.Range, *ssa.BinOp:
				continue
			case *ssa.MapUpdate:
				if x.Map == v {
					values = append(values, x.Value)
					continue
				}
			case *ssa.Store:
				if SameStorage(x.Addr, load.X) {
					continue
				}
			}
			return nil, false
		}
	}
	return values, true
}

// isTransactionStatement reports whether v is a statement of a transaction.
func isTransactionStatement(v ssa.Value) bool {
	if !engine.PointsTo(v.Type(), "database/sql.Stmt") {
		return false
	}
	v = engine.Origin(v)
	if result, ok := v.(*ssa.Extract); ok {
		v = result.Tuple
	}
	call, ok := v.(*ssa.Call)
	return ok && !call.Call.IsInvoke() && len(call.Call.Args) > 0 && engine.PointsTo(call.Call.Args[0].Type(), "database/sql.Tx")
}

// transactionDone returns the edges after which err, the error of a method of a transaction, tells that the transaction has ended.
func transactionDone(err ssa.Value) (edges []Edge) {
	isDone := func(v ssa.Value) bool {
		load, ok := v.(*ssa.UnOp)
		if !ok {
			return false
		}
		global, ok := load.X.(*ssa.Global)
		return ok && global.Name() == "ErrTxDone" && global.Pkg != nil && global.Pkg.Pkg.Path() == "database/sql"
	}
	for _, v := range LoadsOf(err) {
		edges = append(edges, EqualEdges(v, true, isDone)...)
		for _, ref := range *v.Referrers() {
			if call, ok := ref.(*ssa.Call); ok && engine.SSAFuncIs(call.Call.StaticCallee(), "errors.Is") && call.Call.Args[0] == v && isDone(call.Call.Args[1]) {
				edges = append(edges, BoolEdges(call, true)...)
			}
		}
	}
	return edges
}
