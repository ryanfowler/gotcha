package leaks

import (
	"go/token"
	"go/types"
	"regexp"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

var (
	// givesRequestText matches the functions that give a text of a request, which the client selects.
	// The routes of gorilla/mux and chi can have a pattern for the text, such as {id:[0-9]+}, so the rule does not know
	// these packages.
	givesRequestText = regexp.MustCompile(`^(\(net/url\.Values\)\.Get|\(\*net/http\.Request\)\.(FormValue|PostFormValue|PathValue)` +
		`|\(\*github\.com/gin-gonic/gin\.Context\)\.(Param|Query|PostForm|DefaultQuery|DefaultPostForm|GetQuery|GetPostForm)` +
		`|\(github\.com/labstack/echo(/v\d+)?\.Context\)\.(Param|QueryParam|FormValue)` +
		`|\(\*github\.com/gofiber/fiber(/v2)?\.Ctx\)\.(Params|Query|FormValue)|\(github\.com/gofiber/fiber/v3\.Ctx\)\.(Params|Query|FormValue)` +
		`|\(github\.com/julienschmidt/httprouter\.Params\)\.ByName)$`)
)

// A requestFlow describes how a text of a request can become a part of a different text, such as an SQL statement or
// the path of a file.
type requestFlow struct {
	// gives matches the functions that give a text of a request.
	gives *regexp.Regexp
	// builds matches the functions whose result contains their arguments.
	builds *regexp.Regexp
	// uses reports whether a call only uses the text, and does not examine it.
	uses func(call *ssa.Call, name string) bool
}

// source returns the call that gives the text of a request, if v contains this text without a change that makes it safe.
func (f requestFlow) source(v ssa.Value, depth int) *ssa.Call {
	if depth == maxTextSteps {
		return nil
	}
	v = engine.Origin(v)
	if !isString(v.Type()) {
		return nil
	}
	switch x := v.(type) {
	case *ssa.Extract: // the text and whether the request has it
		call, ok := x.Tuple.(*ssa.Call)
		if ok && calleeOf(&call.Call) != nil && f.gives.MatchString(calleeOf(&call.Call).FullName()) {
			return call
		}
	case *ssa.BinOp:
		if x.Op != token.ADD {
			return nil
		}
		if source := f.source(x.X, depth+1); source != nil {
			return source
		}
		return f.source(x.Y, depth+1)
	case *ssa.Call:
		callee := calleeOf(&x.Call)
		if callee == nil {
			return nil
		}
		if f.gives.MatchString(callee.FullName()) {
			return x
		}
		if f.builds.MatchString(callee.FullName()) {
			args := argsOf(&x.Call)
			if callee.Pkg().Path() == "strings" {
				args = args[:1] // the other arguments are not a part of the result
			}
			for _, arg := range args {
				if source := f.source(arg, depth+1); source != nil {
					return source
				}
			}
		}
	}
	return nil
}

// examines reports whether the code possibly examines the text of source, or of a different call that gives the same
// text, as in strconv.Atoi(c.Param("id")).
func (f requestFlow) examines(source *ssa.Call) bool {
	name, key := calleeOf(&source.Call).FullName(), constantKey(source)
	return anyInstr(source.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		return ok && calleeOf(&call.Call) != nil && calleeOf(&call.Call).FullName() == name && constantKey(call) == key && f.examinesText(call, 0)
	})
}

// constantKey returns the first constant text in the arguments of call.
func constantKey(call *ssa.Call) string {
	for _, arg := range call.Call.Args {
		if text, ok := stringConst(arg); ok {
			return text
		}
	}
	return ""
}

// examinesText reports whether the code can refuse some texts: it compares text, or a text that contains it, with a
// different text that is not empty, or gives it to a function that is not known.
func (f requestFlow) examinesText(text ssa.Value, depth int) bool {
	if depth == maxTextSteps {
		return true
	}
	return slices.ContainsFunc(*text.Referrers(), func(ref ssa.Instruction) bool {
		switch x := ref.(type) {
		case *ssa.DebugRef:
			return false
		case *ssa.Extract:
			return x.Index == 0 && f.examinesText(x, depth+1)
		case *ssa.MakeInterface:
			// A function that gets the text as an interface normally only formats or writes it.
			return slices.ContainsFunc(*x.Referrers(), func(ref ssa.Instruction) bool {
				if call := variadicCall(ref); call != nil {
					return f.builds.MatchString(calleeName(call)) && f.examinesText(call, depth+1)
				}
				return canRefuse(ref)
			})
		case *ssa.BinOp:
			if x.Op == token.ADD {
				return f.examinesText(x, depth+1)
			}
			first, _ := stringConst(x.X)
			second, _ := stringConst(x.Y)
			return first != "" || second != "" || !isConst(x.X) && !isConst(x.Y)
		case *ssa.Store:
			call := variadicCall(x)
			return call == nil || f.callExamines(call, depth)
		case *ssa.Call:
			return f.callExamines(x, depth)
		}
		return true
	})
}

// callExamines reports whether a call that gets a text can examine it.
func (f requestFlow) callExamines(call *ssa.Call, depth int) bool {
	if _, ok := call.Call.Value.(*ssa.Builtin); ok {
		return false // len
	}
	name := calleeName(call)
	if f.builds.MatchString(name) {
		return f.examinesText(call, depth+1)
	}
	return name == "" || !f.uses(call, name)
}

// calleeName returns the full name of the function that call calls, or "" if it is not known.
func calleeName(call *ssa.Call) string {
	if callee := calleeOf(&call.Call); callee != nil {
		return callee.FullName()
	}
	return ""
}

// variadicCall returns the call that gets the value that instr stores as one of its variadic arguments.
func variadicCall(instr ssa.Instruction) *ssa.Call {
	store, ok := instr.(*ssa.Store)
	if !ok {
		return nil
	}
	element, ok := store.Addr.(*ssa.IndexAddr)
	if !ok {
		return nil
	}
	array, ok := element.X.(*ssa.Alloc)
	if !ok {
		return nil
	}
	for _, ref := range *array.Referrers() {
		if slice, ok := ref.(*ssa.Slice); ok && len(*slice.Referrers()) == 1 {
			call, _ := (*slice.Referrers())[0].(*ssa.Call)
			return call
		}
	}
	return nil
}

// canRefuse reports whether instr is a call that can examine an argument and refuse it, such as
// validate.Var(id, "uuid").
func canRefuse(instr ssa.Instruction) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	results := call.Call.Signature().Results()
	for i := range results.Len() {
		if basic, ok := results.At(i).Type().Underlying().(*types.Basic); isError(results.At(i).Type()) || ok && basic.Kind() == types.Bool {
			return true
		}
	}
	return false
}
