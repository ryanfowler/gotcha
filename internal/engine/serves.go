package engine

import (
	"go/token"
	"slices"

	"golang.org/x/tools/go/ssa"
)

var (
	startsServer = NewFuncSet(map[string]string{"net/http (*net/http.Server)": "ListenAndServe ListenAndServeTLS Serve ServeTLS"})
	// servesInTurn matches the functions that serve one request for each process, and those for tests, where one client often sends
	// one request after the other.
	servesInTurn = NewFuncSet(map[string]string{"net/http/cgi": "Serve", "net/http/httptest": "NewServer NewTLSServer NewUnstartedServer"})
)

// Serving tells how a package serves HTTP requests.
type Serving struct {
	// Default is true if a server gives its requests directly to http.DefaultServeMux.
	Default bool
	// InTurn is true if the package only has servers that possibly get one request after the other.
	InTurn bool
}

// Serving examines the package for servers of the standard library.
func (p *Program) Serving() (s Serving) {
	parallel := false
	for _, fn := range p.Funcs {
		AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Alloc:
				s.Default = s.Default || IsNamed(Deref(x.Type()), "net/http", "Server") && hasDefaultHandler(x)
			case ssa.CallInstruction:
				callee := x.Common().StaticCallee()
				if startsServer.HasSSAFunc(callee) {
					parallel = true
					last := x.Common().Args[len(x.Common().Args)-1]
					s.Default = s.Default || isDefaultHandler(last)
				}
				s.InTurn = s.InTurn || servesInTurn.HasSSAFunc(callee)
			}
			return false
		})
	}
	s.InTurn = s.InTurn && !parallel
	return s
}

// hasDefaultHandler reports whether the code sets no other handler for the server at an address.
func hasDefaultHandler(server *ssa.Alloc) bool {
	return !slices.ContainsFunc(*server.Referrers(), func(ref ssa.Instruction) bool {
		field, ok := ref.(*ssa.FieldAddr)
		if !ok {
			return false
		}
		v, ok := FieldVar(field)
		return ok && v.Name() == "Handler" && slices.ContainsFunc(*field.Referrers(), func(ref ssa.Instruction) bool {
			store, ok := ref.(*ssa.Store)
			return ok && !isDefaultHandler(store.Val)
		})
	})
}

// isDefaultHandler reports whether a server with the handler v uses http.DefaultServeMux.
func isDefaultHandler(v ssa.Value) bool {
	if box, ok := v.(*ssa.MakeInterface); ok {
		return IsDefaultServeMux(box.X)
	}
	return IsNilConst(v) && IsNamed(v.Type(), "net/http", "Handler")
}

// IsDefaultServeMux reports whether v is a load of http.DefaultServeMux.
func IsDefaultServeMux(v ssa.Value) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return false
	}
	g, ok := load.X.(*ssa.Global)
	return ok && g.Pkg != nil && g.Pkg.Pkg.Path() == "net/http" && g.Name() == "DefaultServeMux"
}
