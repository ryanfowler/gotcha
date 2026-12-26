package security

import (
	"go/types"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// partFlow follows a header or a parameter of a request.
var partFlow = requestFlow{
	isText: func(v ssa.Value) bool {
		call, ok := v.(*ssa.Call)
		if !ok {
			return false
		}
		callee := engine.CalleeOf(&call.Call)
		return readsHeader.HasFunc(callee) && !isOfResponse(call) || givesRequestText.HasFunc(callee) && !readsParsedText(call)
	},
	builds: engine.NewFuncSet(map[string]string{"strings": "TrimSpace ToLower ToUpper"}),
	uses:   func(_ *ssa.Call, name string, _ ssa.Value) bool { return splitsParts.Has(name) || name == "errors.New" },
}

var (
	// namesLoginCheck matches the names of functions that examine who sends a request. namesNoLogin matches the names that
	// namesLoginCheck matches only by accident.
	namesLoginCheck = inspect.NameWords{Contains: inspect.Words("auth validat verif middleware guard protect jwt")}
	namesNoLogin    = inspect.NameWords{Contains: inspect.Words("invalid"), Is: inspect.Words("author authors"), Ends: inspect.Words("author authors")}
)

// CheckRequestParts reports the code of a handler that panics if a request does not have the expected form:
//
//	token := strings.Split(r.Header.Get("Authorization"), " ")[1]
//	token := r.Header.Get("Authorization")[7:]
//	id := r.Header["X-Id"][0]
//
// The rule is silent if the code possibly examines the text or the number of parts first. A handler normally runs after a
// middleware that examines the header Authorization, so the rule reports this header only in code that examines the login.
func CheckRequestParts(c *inspect.Checker) {
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || recovers(fn) || hasFiberContext(fn) { // CheckRequestPanics knows fiber
			continue
		}
		reported := make(map[string]bool) // one time for each header and parameter
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			key, part := unexaminedPart(instr)
			if key == "" || reported[key] || strings.EqualFold(key, "Authorization") && !examinesLogin(fn) || isForTests(c, fn, instr.Pos()) {
				return false
			}
			reported[key] = true
			c.Emit(fn, report.RuleRequestPartPanic, instr.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"a request can cause a panic in this handler",
				"the code uses "+part+" for "+strconv.Quote(key)+", and panics if the request does not have it, so the client gets no correct answer; examine the length first, or use strings.CutPrefix",
				[]report.Evidence{{Pos: instr.Pos(), Label: "the code panics here", Kind: report.StepConflict}})
			return false
		})
	}
}

// unexaminedPart returns the name of the header or the parameter of which instr uses a part, and the words for the part. The
// name is empty if instr uses no such part, or if the code possibly examines before that the request has it.
func unexaminedPart(instr ssa.Instruction) (key, part string) {
	switch x := instr.(type) {
	case *ssa.Slice: // text[7:], but not text[1:], which is correct after a test for an empty text
		size := max(positiveConst(x.Low), positiveConst(x.High))
		if size < 2 || !inspect.IsString(x.X.Type()) {
			return "", ""
		}
		return unexaminedText(x.X, x, strconv.FormatInt(size, 10)+" bytes of ")
	case *ssa.IndexAddr:
		index, isConst := inspect.IntConst(x.Index)
		if !isConst {
			return "", ""
		}
		number := strconv.FormatInt(index+1, 10)
		switch list := engine.Origin(x.X).(type) {
		case *ssa.Call: // strings.Split(text, " ")[1]
			if index > 0 && splitsParts.HasFunc(engine.CalleeOf(&list.Call)) && !countsAnyParts(x.Parent()) {
				return unexaminedText(list.Call.Args[0], x, "part "+number+" of ")
			}
		case *ssa.Lookup: // r.Header["X-Id"][0]
			key, _ = inspect.StringConst(list.Index)
			if key != "" && isRequestValues(list.X) && !readsAgain(x.Parent(), list, key) {
				return key, "value " + number
			}
		}
	}
	return "", ""
}

// unexaminedText returns the name of the header or the parameter with the text v, and prefix with the words for the text.
// The name is empty if v is no such text, or if the code possibly examines it before the instruction at.
func unexaminedText(v ssa.Value, at ssa.Instruction, prefix string) (key, part string) {
	if _, joined := engine.Origin(v).(*ssa.BinOp); joined { // strings.Split(text+" ", " ") always has two parts
		return "", ""
	}
	flow := partFlow
	flow.at = at
	text := flow.source(v, 0)
	if text == nil || flow.examines(text) || comparesTextLength(at.Parent()) {
		return "", ""
	}
	key = constantKey(text.(*ssa.Call))
	if strings.EqualFold(key, "Authorization") && checksBefore(at) {
		return "", ""
	}
	return key, prefix + requestTextName(text)
}

// checksBefore reports whether a function of a different package than the framework gets the full request before at, as in
// jwtMiddleware.CheckJWT(w, r). It can refuse a request without a login, if it has a
// result.
func checksBefore(at ssa.Instruction) bool {
	return engine.AnyInstr(at.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !inspect.CanFollow(call, at) || call.Call.Signature().Results().Len() == 0 {
			return false
		}
		callee := engine.CalleeOf(&call.Call)
		return !isRequestMethod(callee) && slices.ContainsFunc(call.Call.Args, func(arg ssa.Value) bool {
			return inspect.TypeIs(arg.Type(), "net/http.Request", "github.com/gin-gonic/gin.Context")
		})
	})
}

// isRequestMethod reports whether callee is a method of the request, or a function of net/http.
func isRequestMethod(callee *types.Func) bool {
	return callee != nil && callee.Pkg() != nil && (callee.Pkg().Path() == "net/http" || callee.Pkg().Path() == "github.com/gin-gonic/gin")
}

// positiveConst returns the value of v if it is a constant that is more than 0, and otherwise 0.
func positiveConst(v ssa.Value) int64 {
	if v == nil {
		return 0
	}
	n, _ := inspect.IntConst(v)
	return max(n, 0)
}

// comparesTextLength reports whether fn uses the length of a text in a comparison or a calculation with a value that is not 0.
// The rule does not examine if this is the same text, because a helper variable can contain it.
func comparesTextLength(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !inspect.IsBuiltin(&call.Call, "len") || !inspect.IsString(call.Call.Args[0].Type()) {
			return false
		}
		return slices.ContainsFunc(*call.Referrers(), func(ref ssa.Instruction) bool {
			compare, ok := ref.(*ssa.BinOp)
			if !ok {
				return false
			}
			other := compare.X
			if other == ssa.Value(call) {
				other = compare.Y
			}
			n, isConst := inspect.IntConst(other)
			return !isConst || n != 0
		})
	})
}

// examinesLogin reports whether fn is a middleware, or has a name that tells that it examines the login.
func examinesLogin(fn *ssa.Function) bool {
	name := engine.Frame(fn).Name()
	return namesLoginCheck.Matches(name) && !namesNoLogin.Matches(name) || engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		return ok && callsNext.HasFunc(engine.CalleeOf(call.Common()))
	})
}

// countsAnyParts reports whether fn examines the number of parts of a text.
func countsAnyParts(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if !ok || !inspect.IsBuiltin(&call.Call, "len") {
			return false
		}
		split, ok := engine.Origin(call.Call.Args[0]).(*ssa.Call)
		return ok && splitsParts.HasFunc(engine.CalleeOf(&split.Call))
	})
}

// isRequestValues reports whether v is the header or the parameters of a request that the server gets.
func isRequestValues(v ssa.Value) bool {
	v = engine.Origin(v)
	if query, ok := v.(*ssa.Call); ok { // r.URL.Query()
		load, ok := engine.Origin(inspect.ReceiverOf(&query.Call)).(*ssa.UnOp)
		return ok && inspect.CalleeName(query) == "(*net/url.URL).Query" && requestOf(load, "URL") != nil
	}
	return requestOf(v, "Header") != nil || requestOf(v, "Form") != nil || requestOf(v, "PostForm") != nil
}

// readsAgain reports whether fn also uses the values for key at a different place. It then possibly examines or sets them there.
func readsAgain(fn *ssa.Function, first *ssa.Lookup, key string) bool {
	uses := 0
	for _, ref := range *first.Referrers() {
		if _, ok := ref.(*ssa.DebugRef); !ok {
			uses++
		}
	}
	return uses > 1 || engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.Lookup:
			text, _ := inspect.StringConst(x.Index)
			return x != first && strings.EqualFold(text, key)
		case *ssa.MapUpdate: // r.Header["X-Id"] = []string{"default"}
			text, _ := inspect.StringConst(x.Key)
			return strings.EqualFold(text, key)
		case *ssa.Call:
			return slices.ContainsFunc(x.Call.Args, func(arg ssa.Value) bool {
				text, _ := inspect.StringConst(arg)
				return strings.EqualFold(text, key)
			})
		}
		return false
	})
}
