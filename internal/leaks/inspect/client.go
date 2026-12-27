package inspect

import (
	"go/token"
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

// clientOf returns the kind of the client to which v points. The code can keep the client in local variables, in unexported fields, and in
// unexported package variables: then the package shows each value that they get, and each use.
func (c *Checker) clientOf(v ssa.Value) clientKind {
	s := &clientSearch{uses: c.clientUses(), seen: make(map[ssa.Value]bool)}
	s.follow(v)
	return s.kind()
}

// defaultClient returns the kind of http.DefaultClient. Only the code of the package counts: a function that gets this client, and other
// packages, are taken not to change it.
func (c *Checker) defaultClient() clientKind {
	s := &clientSearch{uses: c.clientUses()}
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
	defaults []*ssa.FieldAddr
	// replaced is true if the package replaces http.DefaultClient or http.DefaultTransport.
	replaced bool
}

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
	case *ssa.Field:
		u.opens(x.X.Type())
	case *ssa.ChangeType:
		u.opens(x.X.Type(), x.Type())
	case *ssa.Convert:
		u.opens(x.X.Type(), x.Type())
	case *ssa.Store:
		u.replaced = u.replaced || isDefault(x.Addr, "DefaultTransport") || isDefault(x.Addr, "DefaultClient")
	}
	var ops [8]*ssa.Value
	for _, op := range instr.Operands(ops[:0]) {
		if global, ok := (*op).(*ssa.Global); ok && holdsClient(global.Type().(*types.Pointer).Elem()) {
			u.globals[global] = append(u.globals[global], instr)
		}
	}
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
	uses    *clientUses
	seen    map[ssa.Value]bool
	found   bool // the code makes a client
	limited bool // the code gives a client a time limit
	unknown bool // a value or a use has a different form
}

func (s *clientSearch) kind() clientKind {
	switch {
	case s.unknown || !s.found:
		return unknownClient
	case s.limited:
		return limitedClient
	}
	return plainClient
}

func (s *clientSearch) defaultClient() {
	s.found, s.unknown = true, s.unknown || s.uses.replaced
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
		s.found = s.found || isClient // the zero value is a client
		field, ok := engine.FieldVar(x)
		if !ok || field.Exported() || s.uses.open[field.Origin()] {
			s.unknown = true
			return
		}
		for _, addr := range s.uses.fields[field.Origin()] {
			s.follow(addr)
		}
	case *ssa.Global:
		s.found = s.found || isClient
		s.unknown = s.unknown || token.IsExported(x.Name())
		instrs := s.uses.globals[x]
		uses = &instrs
	case *ssa.FreeVar:
		outer, ok := engine.CapturedValue(x)
		if !ok {
			s.unknown = true
			return
		}
		s.follow(outer)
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
		}
	case *ssa.MakeClosure:
		if literal := x.Fn.(*ssa.Function); literal.Synthetic == "" {
			s.follow(literal.FreeVars[slices.Index(x.Bindings, v)])
			return
		}
	case ssa.CallInstruction:
		// These methods do not change the client, and do not close a connection whose body is open.
		if engine.SSAFuncIs(x.Common().StaticCallee(), "(*net/http.Client).Do", "(*net/http.Client).Get", "(*net/http.Client).Head",
			"(*net/http.Client).Post", "(*net/http.Client).PostForm", "(*net/http.Client).CloseIdleConnections") {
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
			s.unknown = s.unknown || field.Name() == "Transport" || !OnlyLoads(use)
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
			if !ok {
				return use != boxed
			}
			field, ok := engine.FieldVar(addr)
			return !ok || !slices.Contains(safeSettings, field.Name())
		})
}
