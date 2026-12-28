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
	ends     []endOfOne        // the ends of the context, and of each context from which the code makes it
	limit    timeLimit         // tells if the context has ended when the code makes it
	atReturn bool              // the context ends when the function returns, because it is the one of a request to a server
	open     []ssa.Value       // the values that can end the context in a way that the code does not show
	given    []*ssa.Parameter  // the parameters of the function from which the context possibly comes
	hidden   []ssa.Instruction // these possibly end the context before the function returns
}

// endOfOne has the ends of one context.
type endOfOne struct {
	made  ssa.Instruction   // makes the context; nil if it exists when the function starts
	at    []ssa.Instruction // after these, the context has ended: calls and deferred calls of the cancel function, and receives from Done
	after []Edge            // the context has also ended after these steps
}

// before tells about an end before call: always is true if each run of call gets an ended context, and possible if a run can get one.
func (e endOfOne) before(call *ssa.Call) (always, possible bool) {
	at := slices.DeleteFunc(slices.Clone(e.at), func(end ssa.Instruction) bool { _, deferred := end.(*ssa.Defer); return deferred })
	if len(at)+len(e.after) == 0 {
		return false, false
	}
	start := e.made
	if start == nil {
		start = call.Parent().Blocks[0].Instrs[0]
	}
	always = start != call && !engine.Reaches(start, call, func(instr ssa.Instruction) bool { return slices.Contains(at, instr) },
		func(from, to *ssa.BasicBlock) bool { return slices.Contains(e.after, Edge{from, to}) })
	return always, slices.ContainsFunc(at, func(end ssa.Instruction) bool { return engine.MayPrecede(end, call, e.made) })
}

// contextOfCall examines ctx, the context that the call of a uses. If it has ended before the call, the call gives an error and nothing to
// release: a.Ended is then true. If only some runs end it before, a.Assumes gets the condition.
func (c *Checker) contextOfCall(a *Acquisition, ctx ssa.Value) contextEnd {
	s := contextSearch{c: c, fn: a.Call.Parent(), seen: make(map[ssa.Value]bool)}
	s.follow(ctx)
	a.Ended = a.Ended || s.limit.past
	a.givenMore = a.givenMore || s.limit.given
	possible := s.limit.possiblyPast
	for _, end := range s.ends {
		always, sometimes := end.before(a.Call)
		a.Ended = a.Ended || always
		possible = possible || sometimes
	}
	if possible {
		a.Assumes = append(a.Assumes, doubtLive)
	}
	return s.contextEnd
}

// endWithContext adds the ends of ctx, a context whose end releases the value of a, to a. The other actions of a must be known. If the only
// open question is the context that the function gets in a parameter, given is this parameter.
func (c *Checker) endWithContext(a *Acquisition, ctx ssa.Value) (life contextLife, given *ssa.Parameter) {
	s := c.contextOfCall(a, ctx)
	atReturn, conditional := s.atReturn, false
	var later []ssa.Instruction // the deferred calls after the call of a
	var ends []ssa.Instruction
	for _, end := range s.ends {
		a.Nothing = append(a.Nothing, end.after...)
		ends = append(ends, end.at...)
	}
	for _, end := range ends {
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
	if p, ok := s.open[0].(*ssa.Parameter); ok && len(s.open) == 1 && p.Parent() == a.Call.Parent() && len(ends) == 0 {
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
	// durations and deadlines have the results for the values that decide a time limit; see limitOf.
	durations LoopSearch[timeLimit]
	deadlines LoopSearch[moment]
}

func (s *contextSearch) follow(ctx ssa.Value) {
	ctx = engine.Origin(ctx)
	if s.seen[ctx] {
		return
	}
	s.seen[ctx] = true
	end := endOfOne{}
	if made, ok := ctx.(ssa.Instruction); ok && made.Parent() == s.fn {
		end.made = made
	}
	s.examine(ctx, &end)
	defer func() { s.ends = append(s.ends, end) }()
	values, known := s.c.Prog.ValuesOf(ctx)
	switch x := ctx.(type) {
	case *ssa.Const:
		return // a nil context causes a panic
	case *ssa.Parameter:
		if x.Parent() == s.fn {
			s.given = append(s.given, x)
		}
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
				s.cancel(cancel, &end)
			}
		}
		if !onlyCancel {
			s.limit = s.limit.or(s.limitOf(call))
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
		s.given = append(s.given, one.given...)
		s.hidden = append(s.hidden, one.hidden...)
		s.limit = s.limit.or(timeLimit{possiblyPast: one.limit.past || one.limit.possiblyPast, given: one.limit.given})
		ends := one.atReturn || one.limit.past || len(one.open) > 0
		for _, end := range one.ends {
			for _, instr := range end.at {
				s.addHidden(instr)
			}
			ends = ends || len(end.at)+len(end.after) > 0
		}
		return ends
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

// cancel adds the calls of the cancel function v to end. Each use of v must be one of the known forms.
func (s *contextSearch) cancel(v ssa.Value, end *endOfOne) {
	for _, ref := range *v.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			continue
		case *ssa.Call, *ssa.Defer:
			if ref.(ssa.CallInstruction).Common().Value == v && ref.Parent() == s.fn {
				end.at = append(end.at, ref)
				continue
			}
		case *ssa.Store:
			variable, ok := x.Addr.(*ssa.Alloc)
			if !ok {
				break
			}
			if sole, ok := engine.SoleValue(variable); ok && sole == v {
				s.cancelIn(variable, v, end)
				continue
			}
		}
		s.unknownUse(ref, v)
	}
}

// unknownUse records that instr possibly calls the cancel function v, or gives it to code that does.
func (s *contextSearch) unknownUse(instr ssa.Instruction, v ssa.Value) {
	s.open = append(s.open, v)
	if literal, ok := instr.(*ssa.MakeClosure); ok {
		if call := SoleCallOf(literal); call != nil {
			instr = call
		}
	}
	s.addHidden(instr)
}

func (s *contextSearch) addHidden(instr ssa.Instruction) {
	if _, deferred := instr.(*ssa.Defer); !deferred {
		s.hidden = append(s.hidden, instr)
	}
}

// cancelIn adds the calls of the cancel function v that variable keeps to end.
func (s *contextSearch) cancelIn(variable *ssa.Alloc, v ssa.Value, end *endOfOne) {
	for _, ref := range *variable.Referrers() {
		switch x := ref.(type) {
		case *ssa.DebugRef, *ssa.Store:
			continue
		case *ssa.UnOp:
			s.cancel(x, end)
			continue
		case *ssa.MakeClosure:
			call := SoleCallOf(x)
			_, starts := call.(*ssa.Go)
			literal := x.Fn.(*ssa.Function)
			if call != nil && !starts && call.Parent() == s.fn && alwaysCalls(literal, literal.FreeVars[slices.Index(x.Bindings, ssa.Value(variable))]) {
				end.at = append(end.at, call)
				continue
			}
		}
		s.unknownUse(ref, v)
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

// examine adds the places where the function learns that ctx has ended to end.
func (s *contextSearch) examine(ctx ssa.Value, end *endOfOne) {
	engine.AnyInstr(s.fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		switch {
		case call.Call.IsInvoke() && call.Call.Method.Name() == "Err" && engine.Origin(call.Call.Value) == ctx,
			IsContextFunc(call, "Cause") && engine.Origin(call.Call.Args[0]) == ctx:
			end.after = append(end.after, FailedEdges(call)...)
		case call.Call.IsInvoke() && call.Call.Method.Name() == "Done" && engine.Origin(call.Call.Value) == ctx:
			s.receives(call, end)
		}
		return false
	})
}

// receives adds the places after a receive from done, the channel of a context, to end.
func (s *contextSearch) receives(done *ssa.Call, end *endOfOne) {
	for _, b := range s.fn.Blocks {
		for _, instr := range b.Instrs {
			if receive, ok := instr.(*ssa.UnOp); ok && receive.Op == token.ARROW && engine.Origin(receive.X) == done {
				end.at = append(end.at, receive)
			}
		}
		for _, succ := range b.Succs {
			if state := engine.SelectedCase(b, succ); state != nil && engine.Origin(state.Chan) == done {
				end.after = append(end.after, Edge{b, succ})
			}
		}
	}
}

// The conditions about the context of a result set or of a transaction that the code does not always show.
const (
	doubtRowsEnd = "No context or transaction of the query ends soon after the function returns: this end closes the result set."
	doubtLive    = "The context has not ended before the call: with an ended context, the call gives only an error."
	doubtTxEnd   = "The context of the transaction does not end soon after the function returns: this end rolls back the transaction."
	doubtGetLoop = "The loop gets many: their contexts end only when the function returns."
)

// InspectContext tells what the context of the call of a, which gives the resource r, does: a call with an ended context gives nothing, and the
// later end of the context releases a result set, a row, and a transaction. It adds these ends to a. The other actions of a must be known. a.Assumes
// then has the conditions about the context that the code does not show.
func (c *Checker) InspectContext(a *Acquisition, r *Resource) {
	ctx, onlyContext := c.contextOf(&a.Call.Call)
	if r != Rows && r != row && r != Transaction && r != gormTransaction {
		c.inspectStart(a, ctx, onlyContext)
		return
	}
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
		if r == Rows || r == row {
			a.Assumes = append(a.Assumes, doubtRowsEnd)
		} else {
			a.Assumes = append(a.Assumes, doubtTxEnd)
		}
	}
}

// inspectStart is InspectContext for a resource that only the start of the call needs ctx for, such as a sql.Conn. known is false if the call
// possibly uses a different context.
func (c *Checker) inspectStart(a *Acquisition, ctx ssa.Value, known bool) {
	if ctx == nil {
		if !known {
			a.Assumes = append(a.Assumes, doubtLive)
		}
		return
	}
	before := len(a.Assumes)
	end := c.contextOfCall(a, ctx)
	inCallers := func(instr ssa.Instruction) bool { return instr.Parent() != a.Call.Parent() }
	if len(a.Assumes) == before && slices.ContainsFunc(end.hidden, func(instr ssa.Instruction) bool {
		return !inCallers(instr) && engine.MayPrecede(instr, a.Call, nil)
	}) {
		a.Assumes = append(a.Assumes, doubtLive)
	}
	if len(a.Assumes) > before {
		return
	}
	if len(end.given) > 0 {
		a.given = end.given[0]
		if slices.ContainsFunc(end.given, func(p *ssa.Parameter) bool { return p != a.given }) {
			a.given, a.givenMore = nil, true
		}
	}
	// A helper leaves this question to its callers: see a.given.
	if slices.ContainsFunc(end.hidden, inCallers) {
		a.Assumes = append(a.Assumes, doubtLive)
	}
}

// contextOf returns the context that call uses, or nil if there is none whose end changes the result of the call. onlyContext is false if the
// call possibly also uses a different context, or if a transaction possibly releases the result.
func (c *Checker) contextOf(call *ssa.CallCommon) (ctx ssa.Value, onlyContext bool) {
	callee := call.StaticCallee()
	if callee == nil {
		return nil, true // an interface method that opens a reader
	}
	if _, direct := Acquirers.Of(callee); !direct {
		h := c.HelperOf(callee)
		switch {
		case h == nil || h.context == contextNone:
			return nil, true
		case h.context == contextUnknown:
			return nil, false
		}
		return call.Args[h.context-1], true
	}
	switch path := packagePath(callee); path {
	case "gorm.io/gorm":
		ctx = gormContext(call.Args[0])
		return ctx, ctx != nil
	case "database/sql", "github.com/jmoiron/sqlx", "github.com/jinzhu/gorm":
	case "net", "crypto/tls":
		if callee.Name() != "DialContext" {
			return nil, true // a ListenConfig uses the context only to look for the address
		}
	default:
		return nil, true // see the comment of this file about pgx
	}
	// Without a context, these functions use context.Background().
	if i := contextArg(call.Args); i >= 0 {
		ctx = call.Args[i]
	}
	isStatement := engine.PointsTo(call.Args[0].Type(), "database/sql.Stmt")
	return ctx, !isStatement || c.isDatabaseStatement(call.Args[0], make(map[ssa.Value]bool))
}

// contextArg returns the index of the first context in args, or -1.
func contextArg(args []ssa.Value) int {
	return slices.IndexFunc(args, func(arg ssa.Value) bool { return engine.TypeIs(types.Unalias(arg.Type()), "context.Context") })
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
