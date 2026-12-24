package leaks

import (
	"fmt"
	"go/token"
	"regexp"
	"slices"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// sendsBody matches the methods that get a status code and then a body.
	sendsBody = regexp.MustCompile(`^\(\*github\.com/gin-gonic/gin\.Context\)\.(JSON|IndentedJSON|PureJSON|SecureJSON|AsciiJSON|AbortWithStatusJSON|String|XML|YAML)$` +
		`|^\(github\.com/labstack/echo(/v\d+)?\.Context\)\.(JSON|JSONPretty|String|HTML|XML)$`)
	// sendsFiberBody matches the methods that get a body, after the method Status got the status code.
	sendsFiberBody = regexp.MustCompile(`^\(\*?github\.com/gofiber/fiber(/v\d+)?\.Ctx\)\.(JSON|SendString|Send|XML)$`)
	setsFiberCode  = regexp.MustCompile(`^\(\*?github\.com/gofiber/fiber(/v\d+)?\.Ctx\)\.Status$`)
	// emptyText matches a text that tells the client nothing.
	emptyText = regexp.MustCompile(`^\s*(\{\s*\}|\[\s*\]|null|"")?\s*$`)
	// writesReply matches the functions that write to their first argument.
	writesReply = regexp.MustCompile(`^(fmt\.Fprint(f|ln)?|io\.(WriteString|Copy)|encoding/json\.NewEncoder|\(net/http\.ResponseWriter\)\.Write)$`)
	// encodesJSON matches the method that writes with the result of json.NewEncoder.
	encodesJSON = regexp.MustCompile(`^\(\*encoding/json\.Encoder\)\.Encode$`)
)

// checkNoContentBodies reports a body that the client never gets, because the status code permits no body:
//
//	c.JSON(http.StatusNoContent, gin.H{"message": "deleted"})
func (c *checker) checkNoContentBodies() {
	c.eachNamedCall(func(fn *ssa.Function, call *ssa.Call, name string) {
		args, on := call.Call.Args, call.Call.Value
		if !call.Call.IsInvoke() && call.Call.Signature().Recv() != nil {
			args, on = args[1:], args[0]
		}
		switch {
		case sendsBody.MatchString(name):
			if code := codeWithoutBody(args[0]); code != 0 && !isEmptyBody(args[1]) {
				c.reportNoContentBody(fn, call, call.Pos(), code)
			}
		case sendsFiberBody.MatchString(name):
			status, ok := on.(*ssa.Call)
			if !ok || calleeOf(&status.Call) == nil || !setsFiberCode.MatchString(calleeOf(&status.Call).FullName()) {
				return
			}
			codes := status.Call.Args
			if code := codeWithoutBody(codes[len(codes)-1]); code != 0 && !isEmptyBody(args[0]) {
				c.reportNoContentBody(fn, call, status.Pos(), code)
			}
		case name == "(net/http.ResponseWriter).WriteHeader":
			code := codeWithoutBody(args[0])
			if code == 0 {
				return
			}
			uses := usesOfObject(engine.Origin(on))
			for _, use := range uses {
				if writer, ok := use.(*ssa.ChangeInterface); ok {
					uses = append(uses, usesOfObject(writer)...)
				}
			}
			for _, use := range uses {
				write, ok := use.(*ssa.Call)
				if ok && calleeOf(&write.Call) != nil && writesReply.MatchString(calleeOf(&write.Call).FullName()) &&
					engine.Dominates(call, write) && !writesNothing(write) {
					c.reportNoContentBody(fn, write, call.Pos(), code)
				}
			}
		}
	})
}

// codeWithoutBody returns the constant status code v if it permits no body, or 0.
func codeWithoutBody(v ssa.Value) int64 {
	if k, ok := v.(*ssa.Const); ok && k.Value != nil && (k.Int64() == 204 || k.Int64() == 304) {
		return k.Int64()
	}
	return 0
}

// writesNothing reports whether a call of a function in writesReply writes no body.
func writesNothing(write *ssa.Call) bool {
	switch calleeOf(&write.Call).FullName() {
	case "(net/http.ResponseWriter).Write":
		return isEmptyBody(write.Call.Args[0])
	case "encoding/json.NewEncoder":
		return !slices.ContainsFunc(usesOfObject(write), func(use ssa.Instruction) bool {
			call, ok := use.(*ssa.Call)
			return ok && calleeOf(&call.Call) != nil && encodesJSON.MatchString(calleeOf(&call.Call).FullName()) && !isEmptyBody(call.Call.Args[1])
		})
	case "io.WriteString", "fmt.Fprint", "fmt.Fprintf":
		args := argsOf(&write.Call)
		return !slices.ContainsFunc(args[1:], func(arg ssa.Value) bool { return !isEmptyBody(arg) })
	}
	return false
}

// isEmptyBody reports whether v is, or possibly is, nil or empty, or a text such as {}.
func isEmptyBody(v ssa.Value) bool {
	v = madeFrom(v)
	if x, ok := v.(*ssa.Convert); ok {
		v = x.X
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		v = load.X
	}
	switch x := v.(type) {
	case *ssa.Const:
		text, ok := stringConst(x)
		return x.Value == nil || ok && emptyText.MatchString(text)
	case *ssa.MakeMap:
		for _, use := range usesOfObject(x) {
			if _, ok := use.(*ssa.MapUpdate); ok {
				return false
			}
		}
		return true
	case *ssa.Alloc:
		for _, ref := range *x.Referrers() {
			switch ref.(type) {
			case *ssa.FieldAddr, *ssa.IndexAddr, *ssa.Store, ssa.CallInstruction:
				return false
			}
		}
		return true
	case *ssa.Slice:
		array, ok := x.X.(*ssa.Alloc)
		return ok && len(elementsOf(x)) == 0 && isEmptyBody(array)
	case *ssa.Parameter, *ssa.Phi:
		return true
	}
	return false
}

func (c *checker) reportNoContentBody(fn *ssa.Function, body *ssa.Call, status token.Pos, code int64) {
	c.emit(fn, report.RuleNoContentBody, body.Pos(), engine.Frame(fn).RelString(c.pass.Pkg),
		"the client never gets the body of the response",
		fmt.Sprintf("the status %d permits no body, so the client never gets this body; use the status 200, or remove the body", code),
		[]report.Evidence{
			{Pos: status, Label: fmt.Sprintf("the status is %d", code)},
			{Pos: body.Pos(), Label: "this body has no effect", Kind: report.StepConflict},
		})
}
