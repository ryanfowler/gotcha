package security

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// findsInside matches the functions that find a text which is not at the start of a different text.
	findsInside = engine.NewFuncSet(map[string]string{"strings": "Contains HasSuffix"})
	// givesFullAddress matches the methods that give an address with its query.
	givesFullAddress = engine.NewFuncSet(map[string]string{
		"(*net/url.URL)": "String RequestURI",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "OriginalURL",
	})
	namesClientData = inspect.NameWords{Contains: inspect.Words("authoriz authent token session jwt cookie api-key apikey login basicauth")}
	// namesOtherPurpose matches the names of middleware that read the login only for a different purpose.
	namesOtherPurpose = inspect.NameWords{Contains: inspect.Words("csrf xsrf limit throttle")}
)

// CheckSkippedLogins reports a middleware that does not examine the login if the address contains a text, and that also
// searches the query of the address:
//
//	if strings.Contains(r.RequestURI, "/login") { // also true for /admin?x=/login
//		next.ServeHTTP(w, r)
//		return
//	}
//	... // examine the login
func CheckSkippedLogins(c *inspect.Checker) {
	reported := make(map[*ssa.Function]bool)
	c.EachCallIn(func(fn *ssa.Function, call *ssa.Call, name string) {
		if reported[fn] || c.HelpsTestsAt(call.Pos()) || !isFullAddress(call.Call.Args[0]) {
			return
		}
		next := skipsLogin(call)
		if next == nil {
			return
		}
		reported[fn] = true
		c.Emit(fn, report.RuleSkippedLogin, call.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
			"a client can skip the login with a text in the query",
			"the code does not examine the login if the address contains a text, but this address includes the query, so a request such as "+
				exampleAddress(call.Call.Args[1])+" needs no login; compare r.URL.Path with the full paths that need no login",
			[]report.Evidence{
				{Pos: call.Pos(), Label: "the client can put this text in the query"},
				{Pos: next.Pos(), Label: "the code then runs the handler without a login", Kind: report.StepConflict},
			})
	}, findsInside)
}

// exampleAddress returns an address with the text v in its query. The text is not known if v is not constant.
func exampleAddress(v ssa.Value) string {
	text, ok := inspect.StringConst(v)
	if !ok {
		text = "/login"
	}
	if strings.HasPrefix(text, "?") {
		return "/admin" + text
	}
	return "/admin?x=" + text
}

// isFullAddress reports whether v is the address of a request with its query.
func isFullAddress(v ssa.Value) bool {
	v = engine.Origin(v)
	call, ok := v.(*ssa.Call)
	if !ok {
		return requestOf(v, "RequestURI") != nil
	}
	if keepsMeaning.HasFunc(engine.CalleeOf(&call.Call)) && inspect.IsString(call.Type()) { // strings.ToLower(r.RequestURI)
		return isFullAddress(call.Call.Args[0])
	}
	if !givesFullAddress.HasFunc(engine.CalleeOf(&call.Call)) {
		return false
	}
	receiver := inspect.ReceiverOf(&call.Call)
	return !engine.TypeIs(receiver.Type(), "*net/url.URL") || requestOf(engine.Origin(receiver), "URL") != nil
}

// skipsLogin returns the call of the next handler that runs without an examination of the login if test is true. It returns
// nil if the function of test is no middleware that otherwise can refuse a request without a login.
func skipsLogin(test *ssa.Call) ssa.Instruction {
	fn := test.Parent()
	if !readsClientLogin(fn) || namesOtherPurpose.Matches(engine.Frame(fn).Name()) || limitsRate(fn) {
		return nil
	}
	branch, whenTrue := branchOf(test)
	if branch == nil {
		return nil
	}
	skip, examine := branch.Block().Succs[0], branch.Block().Succs[1]
	if !whenTrue {
		skip, examine = examine, skip
	}
	next := firstNext(skip)
	if next == nil && isGinMiddleware(fn) { // gin runs the next handler after a middleware that returns
		next = test
	}
	later := refusals(examine, nil)
	if next == nil || len(later) == 0 || len(refusals(skip, nil)) > 0 {
		return nil
	}
	for earlier := range refusals(fn.Blocks[0], branch.Block()) {
		if !later[earlier] {
			return nil // the code examines the login before the test
		}
	}
	return next
}

// branchOf returns the only branch that uses test, and whether its first successor is that for the result true.
func branchOf(test *ssa.Call) (branch *ssa.If, whenTrue bool) {
	var v ssa.Value = test
	whenTrue = true
	for {
		var use ssa.Instruction
		for _, ref := range *v.Referrers() {
			if _, ok := ref.(*ssa.DebugRef); ok {
				continue
			}
			if use != nil {
				return nil, false
			}
			use = ref
		}
		switch x := use.(type) {
		case *ssa.If:
			return x, whenTrue
		case *ssa.UnOp: // !strings.Contains(...)
			v, whenTrue = x, !whenTrue
		default:
			return nil, false
		}
	}
}

// readsClientLogin reports whether fn reads or examines data that identifies the client, such as the header Authorization.
func readsClientLogin(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || call.Call.Signature().Results().Len() == 0 || findsInside.HasFunc(engine.CalleeOf(&call.Call)) || onlyRecords(call) {
			return false
		}
		callee := engine.CalleeOf(&call.Call)
		return callee != nil && namesClientData.Matches(callee.Name()) ||
			slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
				text, ok := inspect.StringConst(arg)
				return ok && namesClientData.Matches(text)
			})
	})
}

// limitsRate reports whether fn sends the status 429 to a client that sends too many requests.
func limitsRate(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
			status, isConst := inspect.IntConst(arg)
			return isConst && status == http.StatusTooManyRequests
		})
	})
}

// firstNext returns a call of the next handler that a path from the block from reaches, or nil.
func firstNext(from *ssa.BasicBlock) (next ssa.Instruction) {
	walkBlocks(from, nil, func(b *ssa.BasicBlock) bool {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok && next == nil && isNext(call) {
				next = call
			}
		}
		return next == nil
	})
	return next
}

// refusals returns the blocks in which a path from the block from ends the request without a call of the next handler. The path
// does not go through the block avoid, which can be nil. With gin, a middleware refuses a request only if it calls a method such
// as Abort.
func refusals(from, avoid *ssa.BasicBlock) map[*ssa.BasicBlock]bool {
	ofGin := isGinMiddleware(from.Parent())
	found := make(map[*ssa.BasicBlock]bool)
	walkBlocks(from, avoid, func(b *ssa.BasicBlock) bool {
		for _, instr := range b.Instrs {
			if call, ok := instr.(*ssa.Call); ok {
				if stopsNext.HasFunc(engine.CalleeOf(&call.Call)) {
					found[b] = true
				}
				if found[b] || isNext(call) {
					return false
				}
			}
		}
		if endsFunction(b) {
			found[b] = !ofGin
			return false
		}
		return true
	})
	maps.DeleteFunc(found, func(_ *ssa.BasicBlock, refuses bool) bool { return !refuses })
	return found
}

func isGinMiddleware(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && inspect.CalleeName(call) == "(*github.com/gin-gonic/gin.Context).Next"
	})
}

// endsFunction reports whether b returns, or goes to a block that only returns. Some branches share such a block.
func endsFunction(b *ssa.BasicBlock) bool {
	switch b.Instrs[len(b.Instrs)-1].(type) {
	case *ssa.Return:
		return true
	case *ssa.Jump:
		return !slices.ContainsFunc(b.Succs[0].Instrs, func(instr ssa.Instruction) bool {
			switch instr.(type) {
			case *ssa.Return, *ssa.RunDefers, *ssa.DebugRef, *ssa.Phi:
				return false
			}
			return true
		})
	}
	return false
}

// walkBlocks calls visit for each block that a path from the block from reaches without the block avoid. The path ends at a
// block for which visit returns false.
func walkBlocks(from, avoid *ssa.BasicBlock, visit func(*ssa.BasicBlock) bool) {
	seen := make(map[*ssa.BasicBlock]bool)
	var walk func(b *ssa.BasicBlock)
	walk = func(b *ssa.BasicBlock) {
		if b == avoid || seen[b] {
			return
		}
		seen[b] = true
		if visit(b) {
			for _, next := range b.Succs {
				walk(next)
			}
		}
	}
	walk(from)
}
