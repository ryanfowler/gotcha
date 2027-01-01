package security

import (
	"go/token"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// namesLoginHeader matches the names of headers with which a client logs in.
	namesLoginHeader = inspect.NameWords{Is: inspect.Words("Authorization X-Api-Key X-Auth-Token X-Access-Token X-Session-Token")}
	changesHeader    = engine.NewFuncSet(map[string]string{"(net/http.Header)": "Set Del"})
	// keepsToken matches the functions that remove only a part such as "Bearer " from a text, or put the text in a message.
	keepsToken = engine.NewFuncSet(map[string]string{
		"fmt":     "Sprint Sprintf Sprintln",
		"strings": "TrimPrefix CutPrefix TrimSpace Trim TrimLeft Replace ReplaceAll",
	})
	// splitsText matches the functions that give the parts of a text.
	splitsText = engine.NewFuncSet(map[string]string{"strings": "Split SplitN Fields"})
)

// CheckRequestTokenLogs reports the login tokens of requests that a server writes to its log:
//
//	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
//	log.Println("token:", token)
//
// The rule is silent if the server refused the header before, because an attacker cannot use such a token.
//
// A message with all the headers of a request also has the token. The rule then needs the code of the package that reads
// a login from a request. Without it, the server possibly has no login.
func CheckRequestTokenLogs(c *inspect.Checker) {
	var login *ssa.Call // reads a login from a request
	c.EachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		if login == nil && readsLogin(call, name) && !isForTests(c, fn, call.Pos()) {
			login = call
		}
	})
	if login == nil {
		return
	}
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, name string) {
		if isForTests(c, fn, call.Pos()) {
			return
		}
		for _, arg := range writtenValues(call, name) {
			read, what, label := authorizationIn(arg, 0), "", "the code reads the login here"
			if read != nil {
				what = "the header " + inspect.ConstantKey(read)
			} else if isAllHeaders(arg, call) {
				read, what, label = login, "all the headers", "the package reads a login from a request here"
			}
			if read == nil || isRefused(call) {
				continue
			}
			c.Emit(fn, report.RuleRequestTokenInLog, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"the log contains the login token of a person",
				"the message contains "+what+" of a request, so each person who can read the log can use the account until the end of the token; omit it from the message",
				[]report.Evidence{
					{Pos: read.Pos(), Label: label},
					{Pos: call.Pos(), Label: "the code writes the login to the log here", Kind: report.StepConflict},
				})
			return
		}
	}, writesValues)
}

// readsLogin reports whether call, of the function with this name, reads a standard header with a login.
func readsLogin(call *ssa.Call, name string) bool {
	return isLoginHeader(call) || name == "(*net/http.Request).BasicAuth"
}

// isLoginHeader reports whether read gives a header with which a client logs in to this server.
func isLoginHeader(read *ssa.Call) bool {
	return readsHeader.HasFunc(engine.CalleeOf(&read.Call)) && namesLoginHeader.Matches(inspect.ConstantKey(read)) && !isOfResponse(read) &&
		!isOfNewRequest(inspect.ArgsOf(&read.Call)[0])
}

// isAllHeaders reports whether call, in a handler of this server, gets the field Header of the request in v. The result is
// false if the code changes a login header before.
func isAllHeaders(v ssa.Value, call *ssa.Call) bool {
	load, ok := engine.Origin(v).(*ssa.UnOp)
	if !ok || !inspect.TypeIs(load.Type(), "net/http.Header") {
		return false
	}
	addr, ok := load.X.(*ssa.FieldAddr)
	if !ok || !engine.PointsTo(addr.X.Type(), "net/http.Request") || !isOfHandler(addr.X) {
		return false
	}
	return !engine.AnyInstr(call.Parent(), func(instr ssa.Instruction) bool {
		change, ok := instr.(*ssa.Call)
		if !ok || !changesHeader.HasFunc(engine.CalleeOf(&change.Call)) {
			return false
		}
		key := inspect.ConstantKey(change)
		return (key == "" || namesLoginHeader.Matches(key)) && inspect.CanFollow(change, call)
	})
}

// isOfHandler reports whether request is the request that a handler gets: a parameter next to an http.ResponseWriter, or
// the request in the context of a web framework. Other functions with a request can be parts of a client.
func isOfHandler(request ssa.Value) bool {
	switch x := engine.Origin(request).(type) {
	case *ssa.Parameter:
		return slices.ContainsFunc(x.Parent().Params, func(param *ssa.Parameter) bool {
			return inspect.TypeIs(param.Type(), "net/http.ResponseWriter")
		})
	case *ssa.UnOp:
		field, ok := x.X.(*ssa.FieldAddr)
		return ok && inspect.TypeIs(field.X.Type(), "github.com/gin-gonic/gin.Context")
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		return callee != nil && callee.Name() == "Request" && callee.Pkg() != nil && engine.WithoutVersion(callee.Pkg().Path()) == "github.com/labstack/echo"
	}
	return false
}

// authorizationIn returns the call that reads a login header of a request, if v contains the text of the header.
func authorizationIn(v ssa.Value, depth int) *ssa.Call {
	if depth == inspect.MaxTextSteps {
		return nil
	}
	switch x := engine.Origin(v).(type) {
	case *ssa.Extract: // token, ok := strings.CutPrefix(header, "Bearer ")
		if x.Index != 0 {
			return nil
		}
		return authorizationIn(x.Tuple, depth+1)
	case *ssa.BinOp:
		if x.Op != token.ADD {
			return nil
		}
		if read := authorizationIn(x.X, depth+1); read != nil {
			return read
		}
		return authorizationIn(x.Y, depth+1)
	case *ssa.UnOp: // strings.Split(header, " ")[1]
		part, ok := x.X.(*ssa.IndexAddr)
		if !ok {
			return nil
		}
		split, ok := engine.Origin(part.X).(*ssa.Call)
		if index, known := inspect.IntConst(part.Index); !ok || !known || index == 0 || !splitsText.HasFunc(engine.CalleeOf(&split.Call)) {
			return nil // the first part is the word Bearer
		}
		return authorizationIn(split.Call.Args[0], depth+1)
	case *ssa.Call:
		callee := engine.CalleeOf(&x.Call)
		if readsHeader.HasFunc(callee) {
			if isLoginHeader(x) {
				return x
			}
			return nil
		}
		if !keepsToken.HasFunc(callee) {
			return nil
		}
		args := inspect.ArgsOf(&x.Call)
		if strings.HasPrefix(callee.Name(), "Replace") {
			if text, known := inspect.StringConst(args[2]); !known || text != "" {
				return nil // the new text possibly hides the token
			}
		}
		if callee.Pkg().Path() == "strings" {
			args = args[:1] // the other arguments are not a part of the result
		}
		for _, arg := range args {
			if read := authorizationIn(arg, depth+1); read != nil {
				return read
			}
		}
	}
	return nil
}

// isOfNewRequest reports whether headers belong to a request that the program itself sends.
func isOfNewRequest(headers ssa.Value) bool {
	header, ok := engine.Origin(headers).(*ssa.UnOp)
	if !ok {
		return false
	}
	field, ok := header.X.(*ssa.FieldAddr)
	if !ok {
		return false
	}
	result, ok := engine.Origin(field.X).(*ssa.Extract)
	if !ok {
		return false
	}
	made, ok := result.Tuple.(*ssa.Call)
	return ok && strings.HasPrefix(inspect.CalleeName(made), "net/http.NewRequest")
}

// isRefused reports whether instr runs only after a check that failed: there is an error, a function gave false, or the
// text is empty or has a wrong number of parts. A comparison of a text counts only if the text depends on the login, so
// r.URL.Path == "/health" is not such a check.
func isRefused(instr ssa.Instruction) bool {
	refused := false
	engine.Conditions(instr, func(branch *ssa.If, holds bool) {
		cond := branch.Cond
		if not, ok := cond.(*ssa.UnOp); ok && not.Op == token.NOT {
			cond, holds = not.X, !holds
		}
		compare, ok := cond.(*ssa.BinOp)
		if !ok {
			refused = refused || !holds
			return
		}
		equal := holds == (compare.Op == token.EQL)
		switch {
		case isLength(compare.X):
			refused = refused || isShort(compare, holds)
		case compare.Op != token.EQL && compare.Op != token.NEQ:
		case inspect.IsError(compare.X.Type()) || inspect.IsError(compare.Y.Type()):
			refused = refused || !equal
		default:
			text, known := inspect.StringConst(compare.Y)
			refused = refused || known && equal == (text == "") && dependsOnLogin(compare.X)
		}
	})
	return refused
}

// dependsOnLogin reports whether the code possibly calculates v from the login in a request. A function of the program that gets
// the request or its headers possibly reads the login.
func dependsOnLogin(v ssa.Value) bool {
	seen := make(map[ssa.Value]bool)
	var isLogin func(v ssa.Value) bool
	isLogin = func(v ssa.Value) bool {
		switch x := v.(type) {
		case *ssa.Call:
			callee := engine.CalleeOf(&x.Call)
			if readsLogin(x, inspect.CalleeName(x)) ||
				(callee == nil || callee.Pkg() == nil || !engine.IsStdlibPkg(callee.Pkg().Path())) && slices.ContainsFunc(x.Call.Args, givesLogin) {
				return true
			}
		case *ssa.Lookup: // r.Header["Authorization"]
			if key, ok := inspect.StringConst(x.Index); ok && inspect.TypeIs(x.X.Type(), "net/http.Header") && namesLoginHeader.Matches(key) {
				return true
			}
		}
		values := []ssa.Value{engine.Origin(v)}
		if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
			values = append(values, storedAt(engine.Origin(load.X))...)
		}
		return slices.ContainsFunc(values, func(from ssa.Value) bool {
			if from == v || seen[from] {
				return false
			}
			seen[from] = true
			return inspect.DependsOn(from, isLogin)
		})
	}
	return inspect.DependsOn(v, isLogin)
}

// storedAt returns the values that the code stores at addr, also through a different address of the same field of an object.
func storedAt(addr ssa.Value) (values []ssa.Value) {
	field, ok := addr.(*ssa.FieldAddr)
	if !ok {
		if addr.Referrers() == nil {
			return nil // a global variable
		}
		return inspect.StoredIn(addr)
	}
	object := engine.Origin(field.X)
	if object.Referrers() == nil {
		return inspect.StoredIn(field)
	}
	for _, ref := range *object.Referrers() {
		if other, ok := ref.(*ssa.FieldAddr); ok && other.Field == field.Field {
			values = append(values, inspect.StoredIn(other)...)
		}
	}
	return values
}

// givesLogin reports whether a function that gets v can read a login from it.
func givesLogin(v ssa.Value) bool {
	return inspect.IsRequest(v.Type()) || inspect.TypeIs(v.Type(), "net/http.Header")
}

// isShort reports whether a text is empty, or a list does not have the correct number of parts, if compare, which
// compares its length, has the result holds.
func isShort(compare *ssa.BinOp, holds bool) bool {
	limit, _ := inspect.IntConst(compare.Y)
	switch compare.Op {
	case token.EQL:
		return holds == (limit == 0)
	case token.NEQ:
		return holds == (limit != 0)
	case token.LSS, token.LEQ:
		return holds
	}
	return !holds
}

// isLength reports whether v is the result of len.
func isLength(v ssa.Value) bool {
	call, ok := v.(*ssa.Call)
	return ok && inspect.IsBuiltin(&call.Call, "len")
}
