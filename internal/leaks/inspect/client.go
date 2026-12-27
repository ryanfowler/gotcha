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

// clientMethods are the methods that send a request, or that do not change a client. They do not close a connection whose body is open.
var clientMethods = []string{"(*net/http.Client).Do", "(*net/http.Client).Get", "(*net/http.Client).Head", "(*net/http.Client).Post",
	"(*net/http.Client).PostForm", "(*net/http.Client).CloseIdleConnections"}

// clientOf returns the kind of the client to which v points. The code can keep the client in local variables, in unexported fields, and in
// unexported package variables: then the package shows each value that they get, and each use.
func (c *Checker) clientOf(v ssa.Value) clientKind {
	s := &clientSearch{uses: c.clientUses(), seen: make(map[ssa.Value]bool)}
	s.client(v)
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
	pkg     *types.Package
	fields  map[*types.Var][]ssa.Value // each *ssa.FieldAddr and *ssa.Field of the field
	globals map[*ssa.Global][]ssa.Instruction
	// converted has the fields of each struct type that the code converts: a different type then has the same variable.
	converted map[*types.Var]bool
	// replaced is true if the package assigns http.DefaultTransport.
	replaced bool
}

func (c *Checker) clientUses() *clientUses {
	return Memo(c, func() *clientUses {
		u := &clientUses{c.Pass.Pkg, make(map[*types.Var][]ssa.Value), make(map[*ssa.Global][]ssa.Instruction), make(map[*types.Var]bool), false}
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
		if field, ok := engine.FieldVar(x); ok && holdsClient(field.Type()) {
			u.fields[field.Origin()] = append(u.fields[field.Origin()], x)
		}
	case *ssa.Field:
		if of, ok := x.X.Type().Underlying().(*types.Struct); ok && holdsClient(x.Type()) {
			u.fields[of.Field(x.Field).Origin()] = append(u.fields[of.Field(x.Field).Origin()], x)
		}
	case *ssa.ChangeType:
		u.convert(x.X.Type())
		u.convert(x.Type())
	case *ssa.Convert:
		u.convert(x.X.Type())
		u.convert(x.Type())
	case *ssa.Store:
		u.replaced = u.replaced || isDefault(x.Addr, "DefaultTransport")
	}
	var ops [8]*ssa.Value
	for _, op := range instr.Operands(ops[:0]) {
		if global, ok := (*op).(*ssa.Global); ok && holdsClient(global.Type().(*types.Pointer).Elem()) {
			u.globals[global] = append(u.globals[global], instr)
		}
	}
}

// convert adds the fields of t, or of the type to which t points, to converted.
func (u *clientUses) convert(t types.Type) {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if of, ok := t.Underlying().(*types.Struct); ok {
		for field := range of.Fields() {
			u.converted[field.Origin()] = true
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
	for global, uses := range s.uses.globals {
		if !isDefault(global, "DefaultClient") {
			continue
		}
		for _, use := range uses {
			load, ok := use.(*ssa.UnOp)
			if !ok {
				s.unknown = true
				return
			}
			for _, ref := range *load.Referrers() {
				if addr, ok := ref.(*ssa.FieldAddr); ok {
					s.setting(addr)
				}
			}
		}
	}
}

// client examines v, a pointer to a client: what gives its value, and its uses.
func (s *clientSearch) client(v ssa.Value) {
	if s.unknown || s.seen[v] {
		return
	}
	s.seen[v] = true
	switch x := v.(type) {
	case *ssa.Const:
		return // a request of a nil client panics
	case *ssa.Alloc:
		s.found = true
	case *ssa.Phi:
		for _, edge := range x.Edges {
			s.client(edge)
		}
	case *ssa.UnOp:
		if isDefault(x.X, "DefaultClient") {
			s.defaultClient()
			return
		}
		s.variable(x.X)
	case *ssa.Field:
		s.field(x.X.Type().Underlying().(*types.Struct).Field(x.Field))
	default: // a variable with a client that is not a pointer
		s.found = true
		s.declaration(v)
	}
	for _, use := range s.usesOf(v) {
		s.clientUse(v, use)
	}
}

// clientUse examines the use of v, a pointer to a client.
func (s *clientSearch) clientUse(v ssa.Value, use ssa.Instruction) {
	switch x := use.(type) {
	case *ssa.DebugRef, *ssa.UnOp, *ssa.BinOp: // a copy has its own settings
	case *ssa.Phi:
		s.client(x)
	case *ssa.FieldAddr:
		s.setting(x)
	case *ssa.Store:
		if x.Val == v {
			s.variable(x.Addr)
		} else if from, ok := x.Val.(*ssa.UnOp); ok {
			s.client(from.X) // *v = *from
		} else if _, zero := x.Val.(*ssa.Const); !zero {
			s.unknown = true
		}
	case *ssa.MakeClosure:
		if fn := x.Fn.(*ssa.Function); fn.Synthetic == "" {
			s.captured(x, v, s.client)
		} else if method, ok := fn.Object().(*types.Func); !ok || !engine.FuncIs(method, clientMethods...) {
			s.unknown = true
		}
	case ssa.CallInstruction:
		if !engine.SSAFuncIs(x.Common().StaticCallee(), clientMethods...) {
			s.unknown = true
		}
	default:
		s.unknown = true
	}
}

// variable examines addr, the address of a variable with a pointer to a client.
func (s *clientSearch) variable(addr ssa.Value) {
	if s.unknown || s.seen[addr] {
		return
	}
	s.seen[addr] = true
	if _, local := addr.(*ssa.Alloc); !local {
		s.declaration(addr)
	}
	for _, use := range s.usesOf(addr) {
		switch x := use.(type) {
		case *ssa.DebugRef:
		case *ssa.UnOp:
			s.client(x)
		case *ssa.Store:
			if x.Addr != addr {
				s.unknown = true
				return
			}
			s.client(x.Val)
		case *ssa.MakeClosure:
			s.captured(x, addr, s.variable)
		default:
			s.unknown = true
		}
	}
}

// declaration examines all addresses of the variable with the address addr. This variable is a field, a package variable, or a local
// variable that a function literal captures. Other packages must not know it.
func (s *clientSearch) declaration(addr ssa.Value) {
	switch x := addr.(type) {
	case *ssa.FieldAddr:
		if field, ok := engine.FieldVar(x); ok {
			s.field(field)
			return
		}
	case *ssa.Global:
		if x.Pkg != nil && x.Pkg.Pkg == s.uses.pkg && !token.IsExported(x.Name()) {
			return
		}
	case *ssa.FreeVar:
		if outer, ok := engine.CapturedValue(x); ok {
			s.address(outer)
			return
		}
	}
	s.unknown = true
}

func (s *clientSearch) field(field *types.Var) {
	field = field.Origin()
	if field.Exported() || field.Pkg() != s.uses.pkg || s.uses.converted[field] {
		s.unknown = true
		return
	}
	for _, use := range s.uses.fields[field] {
		if _, isAddr := use.(*ssa.FieldAddr); isAddr {
			s.address(use)
		} else if engine.PointsTo(use.Type(), "net/http.Client") {
			s.client(use)
		}
	}
}

// address examines the address of a variable with a client or with a pointer to a client.
func (s *clientSearch) address(addr ssa.Value) {
	if engine.PointsTo(addr.Type(), "net/http.Client") {
		s.client(addr)
	} else {
		s.variable(addr)
	}
}

// captured calls visit for the variable of the function literal that captures v.
func (s *clientSearch) captured(literal *ssa.MakeClosure, v ssa.Value, visit func(ssa.Value)) {
	for i, bound := range literal.Bindings {
		if bound == v {
			visit(literal.Fn.(*ssa.Function).FreeVars[i])
		}
	}
}

func (s *clientSearch) usesOf(v ssa.Value) []ssa.Instruction {
	if global, ok := v.(*ssa.Global); ok {
		return s.uses.globals[global]
	}
	return *v.Referrers()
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
		case store.Addr != addr:
			s.unknown = true
		case field.Name() == "Transport":
			s.unknown = s.unknown || !isNetworkTransport(store.Val)
		default:
			limit, known := IntConst(store.Val)
			s.unknown, s.limited = s.unknown || !known, s.limited || limit > 0
		}
	}
}

// isNetworkTransport reports whether v is the value of the field Transport of a client that sends its requests over the network, and does
// not close a connection whose body is open: nil, http.DefaultTransport, or a new *http.Transport with known settings.
func isNetworkTransport(v ssa.Value) bool {
	switch x := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.UnOp:
		return isDefault(x.X, "DefaultTransport")
	case *ssa.MakeInterface:
		made := loaded(x.X)
		if _, local := made.(*ssa.Alloc); !local && !clonesDefault(made) {
			return false
		}
		return engine.PointsTo(made.Type(), "net/http.Transport") && !slices.ContainsFunc(UsesOfObject(made), func(use ssa.Instruction) bool {
			return !keepsConnections(use)
		})
	}
	return false
}

// clonesDefault reports whether v is http.DefaultTransport.(*http.Transport).Clone().
func clonesDefault(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	if !ok || !engine.SSAFuncIs(call.Call.StaticCallee(), "(*net/http.Transport).Clone") {
		return false
	}
	cast, ok := call.Call.Args[0].(*ssa.TypeAssert)
	if !ok {
		return false
	}
	load, ok := cast.X.(*ssa.UnOp)
	return ok && isDefault(load.X, "DefaultTransport")
}

// safeSettings are the fields of an http.Transport that have no effect on a connection whose body is open.
var safeSettings = []string{"Proxy", "TLSClientConfig", "TLSHandshakeTimeout", "DisableKeepAlives", "DisableCompression", "MaxIdleConns",
	"MaxIdleConnsPerHost", "MaxConnsPerHost", "IdleConnTimeout", "ResponseHeaderTimeout", "ExpectContinueTimeout", "ProxyConnectHeader",
	"MaxResponseHeaderBytes", "WriteBufferSize", "ReadBufferSize", "ForceAttemptHTTP2"}

// dialSettings are the fields of an http.Transport with a function that gives a connection.
var dialSettings = []string{"Dial", "DialContext", "DialTLS", "DialTLSContext"}

// keepsConnections reports whether use, a use of a new *http.Transport, does not close or replace the connections of open bodies.
func keepsConnections(use ssa.Instruction) bool {
	switch x := use.(type) {
	case *ssa.MakeInterface: // the value of the field Transport of a client
		return !slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			if !ok {
				_, debug := ref.(*ssa.DebugRef)
				return !debug
			}
			addr, ok := store.Addr.(*ssa.FieldAddr)
			return !ok || !engine.PointsTo(addr.X.Type(), "net/http.Client")
		})
	case ssa.CallInstruction:
		return engine.SSAFuncIs(x.Common().StaticCallee(), "(*net/http.Transport).CloseIdleConnections")
	case *ssa.FieldAddr:
		field, ok := engine.FieldVar(x)
		if !ok {
			return false
		}
		dial := slices.Contains(dialSettings, field.Name())
		return (dial || slices.Contains(safeSettings, field.Name())) && !slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			if !ok {
				return !OnlyLoads(ref)
			}
			return store.Addr != x || dial && !onlyDials(store.Val)
		})
	}
	return false
}

// dialers are the functions that give a new connection to a server.
var dialers = []string{"net.Dial", "net.DialTimeout", "(*net.Dialer).Dial", "(*net.Dialer).DialContext",
	"crypto/tls.Dial", "crypto/tls.DialWithDialer", "(*crypto/tls.Dialer).Dial", "(*crypto/tls.Dialer).DialContext"}

// onlyDials reports whether the dial function v is a function of dialers, or a function literal that only returns the new connection of one.
func onlyDials(v ssa.Value) bool {
	if k, ok := v.(*ssa.Const); ok {
		return k.IsNil()
	}
	if literal, ok := v.(*ssa.MakeClosure); ok {
		v = literal.Fn
	}
	fn, ok := v.(*ssa.Function)
	if !ok {
		return false
	}
	if callee, ok := fn.Object().(*types.Func); ok {
		return engine.FuncIs(callee, dialers...)
	}
	return !engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		ret, ok := instr.(*ssa.Return)
		return ok && !engine.IsNilConst(ret.Results[0]) && !isNewConn(ret.Results[0])
	})
}

// isNewConn reports whether v is the connection of a call of a function of dialers, and the code only returns it.
func isNewConn(v ssa.Value) bool {
	for {
		if refs := v.Referrers(); refs == nil || slices.ContainsFunc(*refs, func(ref ssa.Instruction) bool {
			switch ref.(type) {
			case *ssa.DebugRef, *ssa.Return, *ssa.MakeInterface:
				return false
			}
			return true
		}) {
			return false
		}
		boxed, ok := v.(*ssa.MakeInterface)
		if !ok {
			break
		}
		v = boxed.X
	}
	conn, ok := v.(*ssa.Extract)
	if !ok || conn.Index != 0 {
		return false
	}
	call, ok := conn.Tuple.(*ssa.Call)
	return ok && engine.SSAFuncIs(call.Call.StaticCallee(), dialers...)
}
