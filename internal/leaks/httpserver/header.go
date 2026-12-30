package httpserver

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/claim"
	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

// WriteHeader and the first write to the body send the headers of the response. A change
// after that has no effect:
//
//	w.WriteHeader(http.StatusCreated)
//	w.Header().Set("Content-Type", "application/json")

// headerChange is an instruction that changes the headers or the status of a response.
type headerChange struct {
	at ssa.Instruction
	// to is the http.ResponseWriter, or the context of gin or of echo.
	to ssa.Value
	// key is the name of the header. It is nil for a status code, a cookie, or a change of
	// more than one header.
	key  ssa.Value
	what string
	// status is the new status code, or nil.
	status ssa.Value
	// ok reports that the change is the status code 200, which each reply without a status
	// code also sends.
	ok bool
	// restores reports that the change copies earlier headers of the response back. A proxy does this after
	// a status code of the class 1xx.
	restores bool
}

// CheckLateHeaders reports a handler that sets a header or the status code after it sent
// the response.
func CheckLateHeaders(c *inspect.Checker) {
	// One function can announce the trailers, and a different one can set them.
	if slices.ContainsFunc(c.Prog.Funcs, func(fn *ssa.Function) bool { return !c.Skip(fn.Pos()) && usesTrailers(fn) }) {
		return
	}
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || forwardsHints(fn) {
			continue
		}
		var sent []sentReply
		var changes []headerChange
		for _, b := range fn.Blocks {
			if inspect.UnreachableBlock(b) {
				continue
			}
			for _, instr := range b.Instrs {
				if change, ok := headerChangeOf(instr); ok && !c.Outcomes().NeedsImpossibleError(instr) {
					changes = append(changes, change)
				}
				if call, ok := instr.(*ssa.Call); ok {
					if r, ok := replyOf(c, &call.Call); ok && r.certain {
						sent = append(sent, sentReply{r, call})
					}
				}
			}
		}
		if len(sent) == 0 || len(changes) == 0 {
			continue
		}
		for _, r := range sent {
			i := slices.IndexFunc(changes, func(h headerChange) bool {
				return inspect.SameOrigin(h.to, r.to) && engine.Dominates(r.at, h.at) && !afterFailure(c, h, r.at) && !isTrailer(h.key) &&
					!(h.ok && !sendsOtherStatus(r.at.Common())) && !(h.restores && !sendsConstantStatus(r.at.Common()))
			})
			if i >= 0 {
				// A writer of the program can keep the header and the body in a buffer. The writer that net/http gives does not do this.
				f := reportLateHeader(c, fn, r, changes[i])
				if to, ok := r.to.(*ssa.Parameter); f != nil && ok && c.GivesOutside(to) && isSurelyLost(r, changes[i], changes) {
					c.ConfirmWay(f, r.at, changes[i].at, inspect.Never, nil)
				}
				break // the other findings of the function have the same cause
			}
		}
	}
}

// isSurelyLost reports whether the client surely gets a response without the change h after the reply r:
//
//   - a status code, if r sends a different one;
//   - a cookie;
//   - a header, if its name shows that it is not a trailer, and if no code before r possibly sets it.
func isSurelyLost(r sentReply, h headerChange, changes []headerChange) bool {
	if h.status != nil {
		late, known := inspect.IntConst(h.status)
		sent, sentKnown := inspect.IntConst(r.status)
		if r.status == nil { // a part of the body, after which the status code is 200
			sent, sentKnown = 200, !r.refuses && !r.complete
		}
		return known && sentKnown && late != sent
	}
	if h.what == "this cookie" {
		return true
	}
	name, known := inspect.StringConst(h.key)
	if !known {
		return false
	}
	isSet := slices.ContainsFunc(changes, func(before headerChange) bool {
		earlier, known := inspect.StringConst(before.key)
		return before.status == nil && before.what != "this cookie" && (!known || strings.EqualFold(earlier, name)) &&
			inspect.SameOrigin(before.to, h.to) && engine.MayPrecede(before.at, r.at, nil)
	})
	return !isSet && !engine.AnyInstr(r.at.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(ssa.CallInstruction)
		if !ok || !engine.MayPrecede(instr, r.at, nil) {
			return false
		}
		callee := call.Common().StaticCallee()
		isKnown := callee != nil && callee.Pkg != nil && engine.IsStdlibPkg(callee.Pkg.Pkg.Path())
		return !isKnown && slices.ContainsFunc(call.Common().Args, func(arg ssa.Value) bool {
			return inspect.SameOrigin(engine.Origin(inspect.MadeFrom(arg)), h.to) || headerOwner(arg) != nil
		})
	})
}

// forwardsHints reports whether fn has the type of the field Got1xxResponse of an
// httptrace.ClientTrace. A proxy uses such a function to send a status code of the class
// 1xx, and then changes the headers for the final response.
func forwardsHints(fn *ssa.Function) bool {
	params := fn.Signature.Params()
	return params.Len() == 2 && types.Identical(params.At(0).Type(), types.Typ[types.Int]) &&
		engine.TypeIs(params.At(1).Type(), "net/textproto.MIMEHeader")
}

func reportLateHeader(c *inspect.Checker, fn *ssa.Function, first sentReply, late headerChange) *claim.Finding {
	name := engine.CalleeOf(first.at.Common()).Name()
	return c.Emit(fn, report.RuleHeaderAfterReply, late.at.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
		"the handler sets "+late.what+" after it sent the response",
		fmt.Sprintf("the client does not get %s: %s at %s sent the status code and the headers before; do this before the call of %s", late.what, name, c.At(first.at.Pos()), name),
		[]report.Evidence{
			{Pos: first.at.Pos(), Label: name + " sends the status code and the headers here"},
			{Pos: late.at.Pos(), Label: "this has no effect", Kind: report.StepConflict},
		})
}

// headerChangeOf returns the change of the response that an instruction makes.
func headerChangeOf(instr ssa.Instruction) (headerChange, bool) {
	change := headerChange{at: instr, what: "this header"}
	if update, ok := instr.(*ssa.MapUpdate); ok { // w.Header()["Name"] = values
		change.to, change.key = headerOwner(update.Map), update.Key
		return change, change.to != nil
	}
	call, ok := instr.(*ssa.Call)
	if !ok {
		return change, false
	}
	callee, args := engine.CalleeOf(&call.Call), call.Call.Args
	if callee == nil {
		return change, false
	}
	if call.Call.IsInvoke() {
		on := call.Call.Value
		switch {
		case callee.Name() == "WriteHeader" && isWriter(on.Type()):
			change.status = call.Call.Args[0]
			code, _ := inspect.IntConst(change.status)
			change.what, change.ok = "this status code", code == 200
		case callee.Name() == "SetCookie" && isEchoContext(on.Type()):
			change.what = "this cookie"
		default:
			return change, false
		}
		change.to = engine.Origin(on)
		return change, true
	}
	switch {
	case engine.FuncIs(callee, "(net/http.Header).Set", "(net/http.Header).Add"):
		change.to, change.key = headerOwner(args[0]), args[1]
	case engine.FuncIs(callee, "maps.Copy"):
		change.to, change.what = headerOwner(args[0]), "these headers"
		change.restores = change.to != nil && isCloneOf(args[1], change.to)
	case engine.FuncIs(callee, "net/http.SetCookie"):
		change.to, change.what = engine.Origin(args[0]), "this cookie"
	case engine.FuncIs(callee, "(*github.com/gin-gonic/gin.Context).Header"):
		change.to, change.key = engine.Origin(args[0]), args[1]
	case engine.FuncIs(callee, "(*github.com/gin-gonic/gin.Context).SetCookie", "(*github.com/labstack/echo/v5.Context).SetCookie"):
		change.to, change.what = engine.Origin(args[0]), "this cookie"
	case engine.FuncIs(callee, "(*github.com/gin-gonic/gin.Context).Status"):
		change.to, change.what, change.status = engine.Origin(args[0]), "this status code", args[1]
	}
	return change, change.to != nil
}

// isCloneOf reports whether h is a copy of the headers of the response to.
func isCloneOf(h, to ssa.Value) bool {
	call, ok := engine.Origin(h).(*ssa.Call)
	if !ok || !isNamed(&call.Call, "Clone") || len(call.Call.Args) == 0 {
		return false
	}
	owner := headerOwner(call.Call.Args[0])
	return owner != nil && inspect.SameOrigin(owner, to)
}

// sendsOtherStatus reports whether a call gets a constant status code that is not 200.
func sendsOtherStatus(call *ssa.CallCommon) bool {
	return slices.ContainsFunc(call.Args, func(arg ssa.Value) bool {
		k, ok := arg.(*ssa.Const)
		return ok && k.Value != nil && k.Value.Kind() == constant.Int && k.Int64() >= 100 && k.Int64() < 600 && k.Int64() != 200
	})
}

// sendsConstantStatus reports whether a call gets a constant status code of a final response.
func sendsConstantStatus(call *ssa.CallCommon) bool {
	return slices.ContainsFunc(call.Args, func(arg ssa.Value) bool {
		k, ok := arg.(*ssa.Const)
		return ok && k.Value != nil && k.Value.Kind() == constant.Int && k.Int64() >= 200
	})
}

// headerOwner returns the response whose headers h holds: the http.ResponseWriter, or the
// context of gin or of echo. It returns nil if h is a different value.
func headerOwner(h ssa.Value) ssa.Value {
	call, ok := engine.Origin(h).(*ssa.Call)
	if !ok || !isNamed(&call.Call, "Header") {
		return nil
	}
	writer := engine.Origin(inspect.ReceiverOf(&call.Call))
	if writer == nil {
		return nil // a function with the name Header
	}
	if load, ok := writer.(*ssa.UnOp); ok && load.Op == token.MUL { // c.Writer.Header() of gin
		if field, ok := load.X.(*ssa.FieldAddr); ok && inspect.IsGinContext(field.X.Type()) {
			return engine.Origin(field.X)
		}
	}
	if made, ok := writer.(*ssa.Call); ok && isNamed(&made.Call, "Response") { // c.Response().Header() of echo
		if context := inspect.ReceiverOf(&made.Call); context != nil && isEchoContext(context.Type()) {
			return engine.Origin(context)
		}
	}
	if isWriter(writer.Type()) {
		return writer
	}
	return nil
}

// isNamed reports whether a call runs a function or a method with this name.
func isNamed(call *ssa.CallCommon, name string) bool {
	callee := engine.CalleeOf(call)
	return callee != nil && callee.Name() == name
}

// afterFailure reports whether the change runs only if a call that sends the response, or a
// part of it, returned an error. The call possibly sent nothing, or the code cannot tell the
// client about the failure in a better way.
func afterFailure(c *inspect.Checker, h headerChange, sent ssa.Instruction) bool {
	for b := h.at.Block(); b != nil && b != sent.Block(); b = b.Idom() {
		if len(b.Preds) != 1 {
			continue
		}
		if failed, ok := failedCall(b.Preds[0], b).(*ssa.Call); ok && (failed == sent || engine.Dominates(sent, failed)) {
			if slices.ContainsFunc(failed.Call.Args, func(arg ssa.Value) bool { return inspect.SameOrigin(engine.Origin(arg), h.to) }) {
				return true
			}
			if r, ok := replyOf(c, &failed.Call); ok && inspect.SameOrigin(r.to, h.to) {
				return true
			}
		}
	}
	return false
}

// usesTrailers reports whether fn sends or reads trailers: headers that come after the body.
func usesTrailers(fn *ssa.Function) bool {
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		if field, ok := instr.(*ssa.FieldAddr); ok {
			if v, ok := engine.FieldVar(field); ok && v.Name() == "Trailer" && v.Pkg() != nil && v.Pkg().Path() == "net/http" {
				return true
			}
		}
		change, ok := headerChangeOf(instr)
		name, _ := inspect.StringConst(change.key)
		return ok && strings.EqualFold(name, "Trailer")
	})
}

// isTrailer reports whether the key of a header is one that net/http sends after the
// body, or that the gRPC protocol uses there.
func isTrailer(key ssa.Value) bool {
	if sum, ok := key.(*ssa.BinOp); ok {
		key = sum.X
	}
	name, ok := inspect.StringConst(key)
	name = strings.ToLower(name)
	return ok && (strings.HasPrefix(name, "trailer:") || strings.HasPrefix(name, "grpc-"))
}
