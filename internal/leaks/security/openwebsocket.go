package security

import (
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

const websocketUpgrader = "*github.com/gorilla/websocket.Upgrader"

var (
	upgradesRequest = engine.NewFuncSet(map[string]string{"(*github.com/gorilla/websocket.Upgrader)": "Upgrade"})
	// acceptsWebSocket matches the functions that open a WebSocket with the options in their last argument.
	acceptsWebSocket = engine.NewFuncSet(map[string]string{"github.com/coder/websocket nhooyr.io/websocket": "Accept"})
	// readsSession matches the functions that find the session for the cookie of a request.
	readsSession = engine.NewFuncSet(map[string]string{
		"(github.com/gorilla/sessions.Store) (*github.com/gorilla/sessions.CookieStore) (*github.com/gorilla/sessions.FilesystemStore)": "Get",
		"github.com/gin-contrib/sessions": "Default DefaultMany",
	})
	// namesPersonCookie matches the names of cookies that tell who a person is, in addition to namesLoginCookie.
	namesPersonCookie = inspect.NameWords{Is: inspect.Words("sid user userid user_id username")}
)

// CheckOpenWebSockets reports a WebSocket that the page of an attacker can use with the login of a different person:
//
//	var upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
//
//	func serve(w http.ResponseWriter, r *http.Request) {
//		cookie, err := r.Cookie("session")
//		...
//		conn, err := upgrader.Upgrade(w, r, nil)
func CheckOpenWebSockets(c *inspect.Checker) {
	var open map[any]ssa.Instruction
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, _ string) {
		callee := engine.CalleeOf(&call.Call)
		var accepts ssa.Instruction // the code that accepts all sites
		switch {
		case upgradesRequest.HasFunc(callee):
			if open == nil {
				open = openUpgraders(c)
			}
			if upgrader := c.FindCallers().Object(call.Call.Args[0]); upgrader != nil {
				accepts = open[upgrader]
			}
		case acceptsWebSocket.HasFunc(callee):
			accepts = skipsOrigin(call.Call.Args[len(call.Call.Args)-1])
		}
		if accepts == nil || isForTests(c, fn, call.Pos()) {
			return
		}
		handler := requestFuncs(fn)
		read := findCall(handler, readsPersonCookie)
		if read == nil || slices.ContainsFunc(handler, examinesSite) {
			return
		}
		finding := c.Emit(fn, report.RuleOpenWebSocket, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"the page of an attacker can use this WebSocket with the login of a person",
			"this WebSocket accepts the pages of all sites (see "+c.At(accepts.Pos())+") and uses the login cookie of the request, so the page of an attacker can open it with the login of a person who visits the page; compare the header Origin with the host first",
			[]report.Evidence{
				{Pos: accepts.Pos(), Label: "the code accepts all sites here"},
				{Pos: read.Pos(), Label: "the handler reads the login cookie here"},
				{Pos: call.Pos(), Label: "the handler opens the WebSocket here", Kind: report.StepConflict},
			})
		if finding != nil {
			finding.Unless, finding.OnlyWith = claim.SameSiteCookies, claim.CrossSiteCookies
			if readsSession.HasFunc(engine.CalleeOf(&read.Call)) {
				finding.OnlyWith = claim.CrossSiteSessions
			}
		}
	})
}

// openUpgraders returns the stores that let an upgrader of the package accept all sites. The keys are the objects.
func openUpgraders(c *inspect.Checker) map[any]ssa.Instruction {
	open, limited := make(map[any]ssa.Instruction), make(map[any]bool)
	examine := func(instr ssa.Instruction) {
		store, ok := instr.(*ssa.Store)
		if !ok {
			return
		}
		address, ok := store.Addr.(*ssa.FieldAddr)
		if !ok || !engine.TypeIs(address.X.Type(), websocketUpgrader) {
			return
		}
		if field, ok := engine.FieldVar(address); !ok || field.Name() != "CheckOrigin" {
			return
		}
		upgrader := c.FindCallers().Object(copyOf(address.X))
		if upgrader == nil {
			return
		}
		if fn := inspect.LiteralOf(inspect.Unconverted(store.Val)); fn != nil && alwaysTrue(fn) {
			open[upgrader] = store
		} else {
			limited[upgrader] = true
		}
	}
	for _, fn := range c.FuncsAndInit() { // a package variable often has the upgrader
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				examine(instr)
			}
		}
	}
	for upgrader := range limited {
		delete(open, upgrader)
	}
	return open
}

// copyOf returns the address to which the code copies the struct at address, or its pointer, or address if there is no copy.
func copyOf(address ssa.Value) ssa.Value {
	literal, ok := address.(*ssa.Alloc)
	if !ok {
		return address
	}
	for _, ref := range *literal.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Val == literal {
			return store.Addr
		}
		load, ok := ref.(*ssa.UnOp)
		if !ok {
			continue
		}
		for _, use := range *load.Referrers() {
			if store, ok := use.(*ssa.Store); ok && store.Val == load {
				return store.Addr
			}
		}
	}
	return address
}

// alwaysTrue reports whether each return statement of fn returns the constant true.
func alwaysTrue(fn *ssa.Function) bool {
	found := false
	for _, b := range fn.Blocks {
		ret, ok := b.Instrs[len(b.Instrs)-1].(*ssa.Return)
		if !ok {
			continue
		}
		if len(ret.Results) != 1 {
			return false
		}
		if value, known := inspect.BoolConstVal(ret.Results[0]); !known || !value {
			return false
		}
		found = true
	}
	return found
}

// skipsOrigin returns the store that lets options accept all sites, or nil if there is none, or if a store changes this.
func skipsOrigin(options ssa.Value) (accepts ssa.Instruction) {
	made, ok := engine.Origin(options).(*ssa.Alloc)
	if !ok {
		return nil
	}
	for _, ref := range *made.Referrers() {
		address, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		if field, ok := engine.FieldVar(address); !ok || field.Name() != "InsecureSkipVerify" {
			continue
		}
		for _, use := range *address.Referrers() {
			if store, ok := use.(*ssa.Store); ok {
				if skips, known := inspect.BoolConstVal(store.Val); !known || !skips {
					return nil
				}
				accepts = store
			}
		}
	}
	return accepts
}

// requestFuncs returns fn and the functions of the package that fn calls with a request, also through other functions.
func requestFuncs(fn *ssa.Function) []*ssa.Function {
	funcs := []*ssa.Function{fn}
	for i := 0; i < len(funcs) && len(funcs) < engine.MaxSteps; i++ {
		engine.AnyInstr(funcs[i], func(instr ssa.Instruction) bool {
			if call, ok := instr.(*ssa.Call); ok {
				callee := call.Call.StaticCallee()
				if callee != nil && callee.Pkg != nil && callee.Pkg == fn.Pkg && !slices.Contains(funcs, callee) && slices.ContainsFunc(callee.Params, isRequestParam) {
					funcs = append(funcs, callee)
				}
			}
			return false
		})
	}
	return funcs
}

// isRequestParam reports whether param is a request or the context of a framework that has one.
func isRequestParam(param *ssa.Parameter) bool { return isRequestType(param.Type()) }

// isRequestType reports whether t is a request or the context of a framework that has one.
func isRequestType(t types.Type) bool {
	name := t.String()
	return name == "*net/http.Request" || name == "*github.com/gin-gonic/gin.Context" || strings.HasPrefix(name, "github.com/labstack/echo/") || strings.HasPrefix(name, "*github.com/labstack/echo/")
}

// findCall returns the first call in funcs that matches, or nil.
func findCall(funcs []*ssa.Function, matches func(call *ssa.Call) bool) (found *ssa.Call) {
	for _, fn := range funcs {
		if engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(*ssa.Call)
			if ok && matches(call) {
				found = call
			}
			return found != nil
		}) {
			break
		}
	}
	return found
}

// readsPersonCookie reports whether call reads a cookie or a session that tells who a person is.
func readsPersonCookie(call *ssa.Call) bool {
	callee := engine.CalleeOf(&call.Call)
	if readsSession.HasFunc(callee) {
		return true
	}
	if !readsCookie.HasFunc(callee) {
		return false
	}
	name := inspect.ConstantKey(call)
	return (namesLoginCookie.Matches(name) || namesPersonCookie.Matches(name)) && !namesOpenCookie.Matches(name)
}

// examinesSite reports whether fn uses the name of a header that tells from which site a request comes.
func examinesSite(fn *ssa.Function) bool {
	var operands [8]*ssa.Value
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		return slices.ContainsFunc(instr.Operands(operands[:0]), func(operand *ssa.Value) bool {
			if operand == nil || *operand == nil {
				return false
			}
			name, ok := inspect.StringConst(*operand)
			return ok && (strings.EqualFold(name, "Origin") || strings.EqualFold(name, "Sec-Fetch-Site"))
		})
	})
}
