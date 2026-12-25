package security

import (
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
	"github.com/ryanfowler/gotcha/internal/leaks/inspect"
	"github.com/ryanfowler/gotcha/internal/report"
)

var (
	// paidEvents has the texts with which only a payment provider tells that a customer paid.
	paidEvents = inspect.Words("checkout.session.completed checkout.session.async_payment_succeeded payment_intent.succeeded " +
		"invoice.paid invoice.payment_succeeded customer.subscription.created charge.succeeded charge.success payment.captured " +
		"order.paid payment_link.paid subscription.charged settlement")
	// paidWords has texts that have this meaning only in a function that namesNotice matches.
	paidWords = inspect.Words("PAID SETTLED")
	// namesNotice matches the names of functions that get a message from a different server.
	namesNotice = inspect.NameWords{Contains: inspect.Words("webhook callback notif xendit"), Is: inspect.Words("ipn")}
	// namesProvider matches the paths of the packages of payment providers.
	namesProvider = inspect.NameWords{Contains: inspect.Words("stripe midtrans xendit razorpay paystack paypal braintree square flutterwave")}
	// namesSender matches the names of functions, fields, and texts for an examination of the sender. The words are also in
	// names that have nothing to do with the sender, but then the rule is only silent.
	namesSender = inspect.NameWords{Contains: inspect.Words("signature signed hmac sha256 sha512 secret token verif auth validat isvalid constructevent " +
		"whitelist allowed clientip remoteaddr checktransaction checkstatus transactionstatus getstatus fetch inquiry simulat mock dummy")}
	// asksServer matches the functions that send a request to a different server.
	asksServer = engine.NewFuncSet(map[string]string{
		"net/http":                            "Get Post NewRequest NewRequestWithContext",
		"(*net/http.Client)":                  "Do Get Post",
		"(net/http.Handler)":                  "ServeHTTP",
		"(*net/http.Request)":                 "BasicAuth",
		"crypto/subtle":                       "ConstantTimeCompare",
		"(context.Context)":                   "Value",
		"(*github.com/gin-gonic/gin.Context)": "MustGet Get GetString GetInt GetUint",
	})
	// plainHeaders has the names of headers that do not tell who the sender is.
	plainHeaders = inspect.Words("content-type user-agent accept origin accept-language x-request-id")
)

// CheckPaymentEvents reports a handler that believes a message about a payment without an examination of the sender:
//
//	c.BindJSON(&event)
//	if event.Type == "checkout.session.completed" {
//		markPaid(event.OrderID) // each client can send this message
//	}
//
// The rule is silent if the handler possibly examines the sender, or asks the provider for the status.
func CheckPaymentEvents(c *inspect.Checker) {
	reported := make(map[*ssa.Call]bool)
	for _, fn := range c.Prog.Funcs {
		if c.Skip(fn.Pos()) || isForTests(c, fn, token.NoPos) {
			continue
		}
		inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
			compare, ok := instr.(*ssa.BinOp)
			if !ok || compare.Op != token.EQL && compare.Op != token.NEQ {
				return false
			}
			value, event := compare.X, paidEvent(fn, compare.Y)
			if event == "" {
				value, event = compare.Y, paidEvent(fn, compare.X)
			}
			if event == "" || !startsWork(compare) {
				return false
			}
			fill := messageCall(rootOf(value), compare)
			if fill == nil || reported[fill] || examinesSender(c, engine.Frame(fn), make(map[*ssa.Function]bool), 0) {
				return false
			}
			reported[fill] = true
			c.Emit(fn, report.RuleUnverifiedPayment, compare.Pos(), engine.Frame(fn).RelString(c.Pass.Pkg),
				"the handler believes each message that tells about a payment",
				"a client can send the message "+event+" to this handler, and the handler does not examine who the sender is, so an attacker gets an order without a payment; examine the signature of the message, or ask the payment provider for the status",
				[]report.Evidence{
					{Pos: fill.Pos(), Label: "the client gives this message"},
					{Pos: compare.Pos(), Label: "the handler believes that a customer paid", Kind: report.StepConflict},
				})
			return false
		})
	}
}

// paidEvent returns the text of v if a payment provider tells with it that a customer paid, or "".
func paidEvent(fn *ssa.Function, v ssa.Value) string {
	text, _ := inspect.StringConst(v)
	if slices.Contains(paidEvents, text) || slices.Contains(paidWords, text) && namesNotice.Matches(engine.Frame(fn).Name()) {
		return text
	}
	return ""
}

// startsWork reports whether the code does something that is not only a log message if the two sides of compare are equal.
func startsWork(compare *ssa.BinOp) bool {
	return slices.ContainsFunc(*compare.Referrers(), func(ref ssa.Instruction) bool {
		branch, ok := ref.(*ssa.If)
		if !ok {
			return false
		}
		next := branch.Block().Succs[0]
		if compare.Op == token.NEQ {
			next = branch.Block().Succs[1]
		}
		return slices.ContainsFunc(next.Instrs, func(instr ssa.Instruction) bool {
			switch x := instr.(type) {
			case *ssa.Call:
				return !inspect.IsLogCall(x) && !isPrint(x)
			case *ssa.Store:
				_, isElement := x.Addr.(*ssa.IndexAddr) // the arguments of a log call
				return !isElement
			}
			return false
		})
	})
}

// isPrint reports whether call is a function of the package fmt.
func isPrint(call *ssa.Call) bool {
	callee := inspect.CalleeOf(&call.Call)
	return callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == "fmt"
}

// rootOf returns the variable that has v in a field or in an element, as in event.Data["status"].(string), or nil.
func rootOf(v ssa.Value) *ssa.Alloc {
	for range engine.MaxSteps {
		v = engine.Origin(inspect.Unconverted(inspect.MadeFrom(v)))
		switch x := v.(type) {
		case *ssa.Alloc:
			return x
		case *ssa.ChangeType:
			v = x.X
		case *ssa.UnOp:
			v = x.X
		case *ssa.FieldAddr:
			v = x.X
		case *ssa.Field:
			v = x.X
		case *ssa.Lookup:
			v = x.X
		case *ssa.TypeAssert:
			v = x.X
		case *ssa.Extract:
			if x.Index != 0 {
				return nil
			}
			v = x.Tuple
		case *ssa.Call:
			if !keepsMeaning.HasFunc(inspect.CalleeOf(&x.Call)) {
				return nil
			}
			v = x.Call.Args[0]
		default:
			return nil
		}
	}
	return nil
}

// messageCall returns the call that fills data from a request before the instruction at, or nil.
func messageCall(data *ssa.Alloc, at ssa.Instruction) (fill *ssa.Call) {
	if data == nil {
		return nil
	}
	inspect.AnyInstr(data.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if ok && inspect.FillsFromRequest(call) && (call.Parent() != at.Parent() || inspect.CanFollow(call, at)) &&
			slices.ContainsFunc(inspect.ArgsOf(&call.Call), func(arg ssa.Value) bool { return inspect.MadeFrom(arg) == ssa.Value(data) }) {
			fill = call
		}
		return fill != nil
	})
	return fill
}

// examinesSender reports whether fn, or a function of the package that it uses, possibly examines who sent a request, or asks
// the payment provider. depth is the number of functions around fn.
func examinesSender(c *inspect.Checker, fn *ssa.Function, seen map[*ssa.Function]bool, depth int) bool {
	if seen[fn] || depth > 3 {
		return false
	}
	seen[fn] = true
	if namesSender.Matches(fn.Name()) {
		return true
	}
	return inspect.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return ok && namesSender.Matches(field.Name()) && !isStatus(field)
		case *ssa.Lookup:
			key, _ := inspect.StringConst(x.Index)
			return namesSender.Matches(strings.ReplaceAll(key, "transaction_status", ""))
		case ssa.CallInstruction:
			callee := inspect.CalleeOf(x.Common())
			if callee == nil {
				return false
			}
			if asksServer.HasFunc(callee) || namesSender.Matches(callee.Name()) && !examinesFields(c, callee) {
				return true
			}
			if callee.Pkg() != nil && !inspect.InModule(c.Pass, callee.Pkg()) && namesProvider.Matches(callee.Pkg().Path()) {
				return true
			}
			if call, ok := instr.(*ssa.Call); ok && readsHeader.HasFunc(callee) && !isOfResponse(call) {
				return !slices.Contains(plainHeaders, strings.ToLower(constantKey(call)))
			}
			next := x.Common().StaticCallee()
			return next != nil && next.Pkg == fn.Pkg && examinesSender(c, next, seen, depth+1)
		}
		return false
	}) || slices.ContainsFunc(fn.AnonFuncs, func(inner *ssa.Function) bool { return examinesSender(c, inner, seen, depth) })
}

// isStatus reports whether field has the status that the sender gives, such as TransactionStatus.
func isStatus(field *types.Var) bool { return strings.HasSuffix(field.Name(), "Status") }

// examinesFields reports whether callee is a function of a library that examines only the form of the data, such as
// Validate of echo.
func examinesFields(c *inspect.Checker, callee *types.Func) bool {
	return strings.HasPrefix(callee.Name(), "Validat") && callee.Pkg() != nil && !inspect.InModule(c.Pass, callee.Pkg())
}
