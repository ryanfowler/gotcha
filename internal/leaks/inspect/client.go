package inspect

import (
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file finds what the code of a package shows about the *http.Client of a request.

// clientKind tells how a client treats a response whose body stays open.
type clientKind int

const (
	unknownClient clientKind = iota // the code does not show each setting of the client
	plainClient                     // the client uses the network, and never closes the connection
	limitedClient                   // the client uses the network, and its field Timeout closes the connection later
)

// clientOf returns the kind of the client to which v points. The code can keep the client in local variables, in fields, in package variables,
// and in parameters. The package shows each value that they get, and each use. Other modules can also give a client to exported code: then
// one run has the client that the package makes, or a plain client if it makes none.
func (c *Checker) clientOf(v ssa.Value) clientKind {
	s := &clientSearch{c: c, uses: c.clientUses(), seen: make(map[ssa.Value]bool)}
	s.follow(v)
	return s.kind()
}

// defaultClient returns the kind of http.DefaultClient. Only the code of the package counts: other packages are taken not to change this
// client.
func (c *Checker) defaultClient() clientKind {
	s := &clientSearch{c: c, uses: c.clientUses()}
	s.defaultClient()
	return s.kind()
}

// clientUses holds the uses of the variables of a package that can have a client: an http.Client or a pointer to it.
type clientUses struct {
	fields  map[*types.Var][]ssa.Value // the addresses of each field
	globals map[*ssa.Global][]ssa.Instruction
	// open has the fields that code can read or change without their address, for example because it converts the struct.
	open map[*types.Var]bool
	// defaults has the addresses of the fields of http.DefaultClient.
	defaults          []*ssa.FieldAddr
	client, transport defaultUse // of http.DefaultClient and http.DefaultTransport
}

// defaultUse tells how a package uses a default object of net/http, and other objects of its type.
type defaultUse struct {
	replaced bool // the package assigns the default variable, or uses its address
	shared   bool // the package gives the object to a variable or a function, so the object can have a different name
	changes  bool // the package changes an object that the same function did not make
}

// canChange reports whether the package can change the default object.
func (d defaultUse) canChange() bool { return d.replaced || d.shared && d.changes }

func (c *Checker) clientUses() *clientUses {
	return Memo(c, func() *clientUses {
		u := &clientUses{fields: make(map[*types.Var][]ssa.Value), globals: make(map[*ssa.Global][]ssa.Instruction), open: make(map[*types.Var]bool)}
		for _, fn := range c.FuncsAndInit() {
			if !c.Skip(fn.Pos()) {
				engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
					u.add(instr)
					return false
				})
			}
		}
		return u
	})
}

func (u *clientUses) add(instr ssa.Instruction) {
	switch x := instr.(type) {
	case *ssa.FieldAddr:
		if load, ok := x.X.(*ssa.UnOp); ok && isDefault(load.X, "DefaultClient") {
			u.defaults = append(u.defaults, x)
		}
		if field, ok := engine.FieldVar(x); ok && holdsClient(field.Type()) {
			u.fields[field.Origin()] = append(u.fields[field.Origin()], x)
		}
		if !isSafeSetting(x) && slices.ContainsFunc(*x.Referrers(), func(use ssa.Instruction) bool { return !engine.OnlyLoads(use) }) {
			u.changes(x.X)
		}
	case *ssa.UnOp:
		u.client.shared = u.client.shared || isDefault(x.X, "DefaultClient") && !usedOnlyBy(x, func(use ssa.Instruction) bool {
			_, setting := use.(*ssa.FieldAddr) // see defaults
			return setting || isRequest(use)
		})
		u.transport.shared = u.transport.shared || isDefault(x.X, "DefaultTransport") && !usedOnlyBy(x, func(use ssa.Instruction) bool {
			made, ok := use.(*ssa.TypeAssert)
			return ok && !made.CommaOk && usedOnlyBy(made, isClone)
		})
	case *ssa.MakeClosure:
		if x.Fn.(*ssa.Function).Synthetic != "" {
			u.changes(x.Bindings[0]) // a method value, possibly of RegisterProtocol
		}
	case ssa.CallInstruction:
		if engine.SSAFuncIs(x.Common().StaticCallee(), "(*net/http.Transport).RegisterProtocol") {
			u.changes(x.Common().Args[0])
		}
	case *ssa.Field:
		u.opens(x.X.Type())
	case *ssa.ChangeType:
		u.opens(x.X.Type(), x.Type())
		u.changesType(x.X.Type()) // through a pointer to a different type
	case *ssa.Convert:
		u.opens(x.X.Type(), x.Type())
		u.changesType(x.X.Type())
	case *ssa.Store:
		u.changes(x.Addr)
	}
	var ops [8]*ssa.Value
	for _, op := range instr.Operands(ops[:0]) {
		if isDefault(*op, "DefaultClient") || isDefault(*op, "DefaultTransport") {
			u.gives(*op, instr)
		}
		if global, ok := (*op).(*ssa.Global); ok && holdsClient(global.Type().(*types.Pointer).Elem()) {
			u.globals[global] = append(u.globals[global], instr)
		}
	}
}

// gives records the use instr of the variable for a default object. Each use that is not a load can replace the object: a store does this,
// and other code can do it if it has the address of the variable.
func (u *clientUses) gives(variable ssa.Value, instr ssa.Instruction) {
	switch instr.(type) {
	case *ssa.UnOp, *ssa.DebugRef:
		return
	}
	if isDefault(variable, "DefaultClient") {
		u.client.replaced = true
	} else {
		u.transport.replaced = true
	}
}

// changes records a change of the object to which v points, if v is a client or a transport that the function did not make.
func (u *clientUses) changes(v ssa.Value) {
	if load, ok := v.(*ssa.UnOp); ok && isDefault(load.X, "DefaultClient") {
		return // see defaults
	}
	switch from := engine.Origin(v).(type) {
	case *ssa.Alloc, *ssa.FieldAddr, *ssa.Global:
		return // the address of a new object, or of a variable that has the object itself
	case *ssa.Call:
		if isClone(from) {
			return
		}
	}
	u.changesType(v.Type())
}

// changesType records a change of a client or a transport if t is a pointer to one.
func (u *clientUses) changesType(t types.Type) {
	u.client.changes = u.client.changes || engine.PointsTo(t, "net/http.Client")
	u.transport.changes = u.transport.changes || engine.PointsTo(t, "net/http.Transport")
}

// usedOnlyBy reports whether each use of v is a comparison or an instruction that match accepts.
func usedOnlyBy(v ssa.Value, match func(ssa.Instruction) bool) bool {
	return !slices.ContainsFunc(*v.Referrers(), func(use ssa.Instruction) bool {
		switch use.(type) {
		case *ssa.DebugRef, *ssa.BinOp:
			return false
		}
		return !match(use)
	})
}

// isClone reports whether instr makes a copy of a transport.
func isClone(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	return ok && engine.SSAFuncIs(call.Call.StaticCallee(), "(*net/http.Transport).Clone")
}

// isRequest reports whether instr calls a method of a client. These methods do not change the client, and do not close a connection whose
// body is open.
func isRequest(instr ssa.Instruction) bool {
	call, ok := instr.(ssa.CallInstruction)
	return ok && engine.SSAFuncIs(call.Common().StaticCallee(), "(*net/http.Client).Do", "(*net/http.Client).Get", "(*net/http.Client).Head",
		"(*net/http.Client).Post", "(*net/http.Client).PostForm", "(*net/http.Client).CloseIdleConnections")
}

// opens adds the fields of the structs with the given types, or of the structs to which they point, to open.
func (u *clientUses) opens(ts ...types.Type) {
	for _, t := range ts {
		if ptr, ok := t.Underlying().(*types.Pointer); ok {
			t = ptr.Elem()
		}
		if of, ok := t.Underlying().(*types.Struct); ok {
			for field := range of.Fields() {
				u.open[field.Origin()] = true
			}
		}
	}
}

// holdsClient reports whether a variable of the type t has a client or a pointer to a client.
func holdsClient(t types.Type) bool {
	return engine.TypeIs(types.Unalias(t), "net/http.Client") || engine.PointsTo(t, "net/http.Client")
}

// isDefault reports whether v is the address of the variable name of net/http, such as DefaultClient.
func isDefault(v ssa.Value, name string) bool {
	global, ok := v.(*ssa.Global)
	return ok && global.Name() == name && global.Pkg != nil && global.Pkg.Pkg.Path() == "net/http"
}

// clientSearch examines each value that can be the client of a request, and each use of it. Each must have one of the known forms.
type clientSearch struct {
	c       *Checker
	uses    *clientUses
	seen    map[ssa.Value]bool
	found   bool // the code makes a client, or other modules can give one
	limited bool // the code gives a client a time limit
	unknown bool // a value or a use has a different form
}

func (s *clientSearch) kind() clientKind {
	switch {
	case s.unknown || !s.found || s.uses.transport.canChange(): // a client without a transport uses the default one
		return unknownClient
	case s.limited:
		return limitedClient
	}
	return plainClient
}

func (s *clientSearch) defaultClient() {
	s.found, s.unknown = true, s.unknown || s.uses.client.canChange()
	for _, addr := range s.uses.defaults {
		s.setting(addr)
	}
}

// follow examines v, a pointer to a client or the address of a variable with such a pointer: what gives its value, and its uses.
func (s *clientSearch) follow(v ssa.Value) {
	if s.unknown || s.seen[v] {
		return
	}
	s.seen[v] = true
	isClient := engine.PointsTo(v.Type(), "net/http.Client")
	uses := v.Referrers()
	switch x := v.(type) {
	case *ssa.Const:
		return // a request of a nil client panics
	case *ssa.Alloc:
		s.found = s.found || isClient
	case *ssa.UnOp:
		if isDefault(x.X, "DefaultClient") {
			s.defaultClient()
			return
		}
		s.follow(x.X)
	case *ssa.FieldAddr:
		field, ok := engine.FieldVar(x)
		fromOutside := ok && field.Exported() && isExportedType(x.X.Type()) && s.c.isImportable()
		s.found = s.found || isClient || fromOutside // the zero value is a client
		if !ok || s.uses.open[field.Origin()] {
			s.unknown = true
			return
		}
		for _, addr := range s.uses.fields[field.Origin()] {
			s.follow(addr)
		}
	case *ssa.Global:
		s.found = s.found || isClient
		instrs := s.uses.globals[x]
		uses = &instrs
	case *ssa.FreeVar:
		outer, ok := engine.CapturedValue(x)
		if !ok {
			s.unknown = true
			return
		}
		s.follow(outer)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			s.follow(edge)
		}
	case *ssa.Parameter:
		if s.c.givesOutside(x) {
			s.found = true
			break
		}
		calls, _ := s.c.Prog.CallsOf(x.Parent()) // each of them is a run, also if there are other calls
		s.unknown = s.unknown || len(calls) == 0
		for _, call := range calls {
			s.follow(call.Common().Args[slices.Index(x.Parent().Params, x)])
		}
	default:
		s.unknown = true
		return
	}
	for _, use := range *uses {
		s.use(v, use, isClient)
	}
}

// use examines a use of v; see follow. isClient tells that v points to a client.
func (s *clientSearch) use(v ssa.Value, use ssa.Instruction, isClient bool) {
	switch x := use.(type) {
	case *ssa.DebugRef, *ssa.BinOp:
		return
	case *ssa.Phi:
		s.follow(x)
		return
	case *ssa.UnOp:
		if !isClient { // a copy of a client has its own settings
			s.follow(x)
		}
		return
	case *ssa.FieldAddr:
		s.setting(x)
		return
	case *ssa.Store:
		from, isLoad := x.Val.(*ssa.UnOp)
		_, isZero := x.Val.(*ssa.Const)
		p, isGiven := x.Val.(*ssa.Parameter)
		switch {
		case x.Val == v && isClient:
			s.follow(x.Addr)
			return
		case x.Addr == v && !isClient:
			s.follow(x.Val)
			return
		case x.Addr == v && isLoad:
			s.follow(from.X) // *v = *from
			return
		case x.Addr == v && isZero:
			return
		case x.Addr == v && isGiven && s.c.givesOutside(p):
			s.found = true
			return
		}
	case *ssa.MakeClosure:
		if literal := x.Fn.(*ssa.Function); literal.Synthetic == "" {
			s.follow(literal.FreeVars[slices.Index(x.Bindings, v)])
			return
		}
	case ssa.CallInstruction:
		if isRequest(x) {
			return
		}
		if fn := x.Common().StaticCallee(); fn != nil && len(fn.Blocks) > 0 {
			for i, arg := range x.Common().Args {
				if arg == v {
					s.follow(fn.Params[i])
				}
			}
			return
		}
	}
	s.unknown = true
}

// setting examines the uses of addr, the address of a field of a client.
func (s *clientSearch) setting(addr *ssa.FieldAddr) {
	field, ok := engine.FieldVar(addr)
	if !ok || field.Name() != "Timeout" && field.Name() != "Transport" {
		s.unknown = s.unknown || !ok
		return
	}
	for _, use := range *addr.Referrers() {
		store, ok := use.(*ssa.Store)
		switch {
		case !ok:
			s.unknown = true // the code possibly sends no request with a client that has no limit
		case field.Name() == "Transport":
			s.unknown = s.unknown || !isNetworkTransport(store.Val)
		default:
			limit, known := IntConst(store.Val)
			s.unknown, s.limited = s.unknown || !known, s.limited || limit > 0
		}
	}
}

// safeSettings are the fields of an http.Transport that do not replace a connection, or close one whose body is open.
var safeSettings = []string{"Proxy", "TLSClientConfig", "TLSHandshakeTimeout", "DisableKeepAlives", "DisableCompression", "MaxIdleConns",
	"MaxIdleConnsPerHost", "MaxConnsPerHost", "IdleConnTimeout", "ResponseHeaderTimeout", "ExpectContinueTimeout", "ForceAttemptHTTP2"}

// isNetworkTransport reports whether v is nil, or a new *http.Transport that only this client uses, and that has only safe settings.
func isNetworkTransport(v ssa.Value) bool {
	boxed, ok := v.(*ssa.MakeInterface)
	if !ok {
		return engine.IsNilConst(v)
	}
	made, ok := loaded(boxed.X).(*ssa.Alloc)
	return ok && engine.PointsTo(made.Type(), "net/http.Transport") && len(UsesOfObject(boxed)) == 1 &&
		!slices.ContainsFunc(UsesOfObject(made), func(use ssa.Instruction) bool {
			addr, ok := use.(*ssa.FieldAddr)
			return use != boxed && (!ok || !isSafeSetting(addr))
		})
}

// isSafeSetting reports whether addr is the address of one of the safe settings of an *http.Transport.
func isSafeSetting(addr *ssa.FieldAddr) bool {
	field, ok := engine.FieldVar(addr)
	return ok && engine.PointsTo(addr.X.Type(), "net/http.Transport") && slices.Contains(safeSettings, field.Name())
}
