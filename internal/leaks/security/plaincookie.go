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
	// personCookies has the names of cookies that tell who a person is, and roleCookies the names of cookies that tell the
	// rights of a person, in small letters and without separators.
	personCookies = inspect.Words("userid uid user username email useremail accountid customerid adminid")
	roleCookies   = inspect.Words("role userrole isadmin admin")
	// keepsMeaning matches the functions that change the form of their first argument, but keep its meaning.
	keepsMeaning = engine.NewFuncSet(map[string]string{"strconv": "Atoi ParseInt ParseUint", "strings": "TrimSpace ToLower ToUpper"})
	// foldsCase and runsStatement match a comparison that ignores the case, and the use of a prepared statement.
	foldsCase     = engine.NewFuncSet(map[string]string{"strings": "EqualFold"})
	runsStatement = engine.NewFuncSet(map[string]string{"(*database/sql.Stmt)": "Exec ExecContext"})
	// keepsPerson matches the functions with which a middleware tells the next handlers who the person is.
	keepsPerson = engine.NewFuncSet(map[string]string{
		"context":                             "WithValue",
		"(*github.com/gin-gonic/gin.Context)": "Set",
		"(github.com/labstack/echo/v*.Context) (*github.com/labstack/echo/v5.Context)":                         "Set",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "Locals",
	})
	// namesFind matches the names of functions of the program that find a person or the data of a person.
	namesFind = inspect.NameWords{Contains: inspect.Words("byid byuserid byuser byemail byusername getuser finduser loaduser")}
	// namesNoFind matches the names that namesFind also matches, but that only sort, select, or show data.
	namesNoFind = inspect.NameWords{Starts: inspect.Words("sort order group filter"), Contains: inspect.Words("getusername getuseragent greeting locale theme")}
	// namesProof matches the names of functions and cookies that prove who a person is. A cookie that namesOpenCookie matches,
	// such as csrf_token, is no proof.
	namesProof = inspect.NameWords{Is: inspect.Words("sid"), Contains: inspect.Words("session sessid token jwt decrypt hmac signature unsign")}
)

// CheckPlainCookies reports a server that believes a cookie without a proof:
//
//	cookie, _ := r.Cookie("user_id")
//	db.QueryRow("SELECT name FROM users WHERE id = ?", cookie.Value)
//
// A client can change the cookie to the ID of a different person. The rule is silent if the package also examines a session,
// a token, or a signature.
func CheckPlainCookies(c *inspect.Checker) {
	proof := false
	c.EachNamedCall(func(_ *ssa.Function, call *ssa.Call, name string) {
		callee := engine.CalleeOf(&call.Call)
		proof = proof || callee != nil && namesProof.Matches(callee.Name()) ||
			readsCookie.Has(name) && namesProof.Matches(inspect.ConstantKey(call)) && !namesOpenCookie.Matches(inspect.ConstantKey(call))
	})
	if proof {
		return
	}
	reported := make(map[*ssa.Call]bool)
	emit := func(fn *ssa.Function, read *ssa.Call, at token.Pos, what string) {
		if read == nil || reported[read] || isForTests(c, fn, at) {
			return
		}
		reported[read] = true
		c.Emit(fn, report.RulePlainCookie, at, engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can use the account of a different person",
			"the server "+what+" the cookie "+inspect.ConstantKey(read)+" and has no proof that the value is correct, so a client can change it; store a random session ID in the cookie, or sign the value",
			[]report.Evidence{
				{Pos: read.Pos(), Label: "the client gives this cookie"},
				{Pos: at, Label: "the server believes the value here", Kind: report.StepConflict},
			})
	}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) {
			continue
		}
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.BinOp:
				if x.Op == token.EQL || x.Op == token.NEQ {
					emit(fn, comparedRole(x.X, x.Y), x.Pos(), "gives rights to a person with")
				}
			case *ssa.Call:
				callee := engine.CalleeOf(&x.Call)
				if foldsCase.HasFunc(callee) {
					emit(fn, comparedRole(x.Call.Args[0], x.Call.Args[1]), x.Pos(), "gives rights to a person with")
				}
				if callee == nil || !findsRows.HasFunc(callee) && !getsSQL.HasFunc(callee) && !runsStatement.HasFunc(callee) && !keepsPerson.HasFunc(callee) &&
					!(namesFind.Matches(callee.Name()) && !namesNoFind.Matches(callee.Name()) && callee.Pkg() != nil && inspect.InModule(c.Pass, callee.Pkg())) {
					return false
				}
				for _, arg := range inspect.ArgsOf(&x.Call) {
					emit(fn, cookieIn(arg, personCookies, 0), x.Pos(), "identifies a person with")
				}
			}
			return false
		})
	}
}

// comparedRole returns the call that reads a cookie with rights, if one of x and y is its value and the
// other one is a constant such as "admin".
func comparedRole(x, y ssa.Value) *ssa.Call {
	for _, sides := range [][2]ssa.Value{{x, y}, {y, x}} {
		if text, ok := inspect.StringConst(sides[1]); ok && text != "" {
			return cookieIn(sides[0], roleCookies, 0)
		}
	}
	return nil
}

// cookieIn returns the call that reads a cookie with one of the names, if v is the value of this cookie, or the number in it.
// v can also be the result of a function of the same package, such as currentUserID(r). depth is the number of such functions
// around v.
func cookieIn(v ssa.Value, names []string, depth int) *ssa.Call {
	for range engine.MaxSteps {
		v = engine.Origin(inspect.Unconverted(inspect.MadeFrom(v)))
		if load, ok := v.(*ssa.UnOp); ok {
			addr, ok := load.X.(*ssa.FieldAddr)
			if !ok || !engine.PointsTo(addr.X.Type(), "net/http.Cookie") {
				return nil
			}
			if field, ok := engine.FieldVar(addr); !ok || field.Name() != "Value" {
				return nil
			}
			v = engine.Origin(addr.X)
		}
		result := 0
		if pair, ok := v.(*ssa.Extract); ok {
			v, result = pair.Tuple, pair.Index
		}
		call, ok := v.(*ssa.Call)
		if !ok {
			return nil
		}
		if keepsMeaning.HasFunc(engine.CalleeOf(&call.Call)) {
			v = call.Call.Args[0]
			continue
		}
		name := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(inspect.ConstantKey(call)))
		if readsCookie.Has(inspect.CalleeName(call)) {
			if result == 0 && slices.Contains(names, name) && !makesCookie(call.Parent(), inspect.ConstantKey(call)) {
				return call
			}
			return nil
		}
		return returnedCookie(call, result, names, depth+1)
	}
	return nil
}

// returnedCookie is cookieIn for a result of the function that call uses, if it is a function of the same package.
func returnedCookie(call *ssa.Call, result int, names []string, depth int) (read *ssa.Call) {
	callee := call.Call.StaticCallee()
	if callee == nil || callee.Pkg != call.Parent().Pkg || depth > 2 {
		return nil
	}
	engine.AnyInstr(callee, func(instr ssa.Instruction) bool {
		if ret, ok := instr.(*ssa.Return); ok && result < len(ret.Results) {
			read = cookieIn(engine.ReturnedValue(ret, result), names, depth)
		}
		return read != nil
	})
	return read
}

// makesCookie reports whether fn possibly gives a value to the cookie with this name. A function that reads a cookie and also
// makes it normally gives a random name to a visitor without an account.
func makesCookie(fn *ssa.Function, name string) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok {
			return false
		}
		callee := engine.CalleeOf(&call.Call)
		if callee == nil || callee.Name() != "SetCookie" && !sendsFiberCookie.HasFunc(callee) {
			return false
		}
		sent, removes := sentName(call)
		return !removes && (sent == "" || sent == name)
	})
}

// sentName returns the name of the cookie that call sends, or "" if it is not known. removes is true if the cookie has a
// negative age, so that the client removes it.
func sentName(call *ssa.Call) (name string, removes bool) {
	args := argsAfterReceiver(call)
	if len(args) == 0 {
		return "", false
	}
	if len(args) == 7 { // SetCookie(name, value, maxAge, ...) of gin
		age, known := inspect.IntConst(args[2])
		return constantText(args[0]), known && age < 0
	}
	made, ok := engine.Origin(args[len(args)-1]).(*ssa.Alloc)
	if !ok {
		return "", false
	}
	for _, ref := range *made.Referrers() {
		addr, ok := ref.(*ssa.FieldAddr)
		if !ok {
			continue
		}
		field, _ := engine.FieldVar(addr)
		for _, use := range *addr.Referrers() {
			store, ok := use.(*ssa.Store)
			if !ok || field == nil {
				continue
			}
			switch field.Name() {
			case "Name":
				name = constantText(store.Val)
			case "MaxAge":
				age, known := inspect.IntConst(store.Val)
				removes = known && age < 0
			}
		}
	}
	return name, removes
}
