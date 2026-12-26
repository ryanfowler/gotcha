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
		"order.paid payment_link.paid subscription.charged")
	// paidWords has texts that have this meaning only in a function that gets a message, or in a field such as
	// transaction_status.
	paidWords = inspect.Words("PAID SETTLED settlement")
	// namesNotice matches the names of functions that get a message from a different server.
	namesNotice = inspect.NameWords{Contains: inspect.Words("webhook callback notif xendit"), Is: inspect.Words("ipn")}
	// namesProvider matches the paths of the packages of payment providers.
	namesProvider = inspect.NameWords{Contains: inspect.Words("stripe midtrans xendit razorpay paystack paypal braintree square flutterwave")}
	// namesSender matches the names of functions, fields, and texts for an examination of the sender. The words are also in
	// names that have nothing to do with the sender, but then the rule is only silent.
	namesSender = inspect.NameWords{Contains: inspect.Words("signature signed hmac sha256 sha512 secret token verif auth validat isvalid constructevent " +
		"whitelist allowed clientip remoteaddr checktransaction checkstatus getstatus fetch inquiry simulat mock dummy")}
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
	// namesAnswer matches the names of functions that send a reply or a chat message, or make an error.
	namesAnswer = inspect.NameWords{Contains: inspect.Words("respon reply json error sendmessage sendtochannel slack discord telegram"), Is: inspect.Words("Error String Write Success OK")}
	// namesFramework matches the paths of web frameworks and of libraries that write a log.
	namesFramework = inspect.NameWords{Contains: inspect.Words("/gin /echo /fiber /fasthttp /zap /zerolog /logrus")}
	// readsMoreHeaders matches methods that read a header in a different form than readsHeader.
	readsMoreHeaders = engine.NewFuncSet(map[string]string{
		"(net/http.Header)":                            "Values",
		"(*github.com/valyala/fasthttp.RequestHeader)": "Peek PeekAll PeekBytes",
		"(*github.com/gofiber/fiber.Ctx) (*github.com/gofiber/fiber/v2.Ctx) (github.com/gofiber/fiber/v3.Ctx)": "GetReqHeaders ReqHeaderParser",
		"(*github.com/gin-gonic/gin.Context)": "ShouldBindHeader BindHeader",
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
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			compare, ok := instr.(*ssa.BinOp)
			if !ok || compare.Op != token.EQL && compare.Op != token.NEQ {
				return false
			}
			value, event := compare.X, paidEvent(fn, compare.X, compare.Y)
			if event == "" {
				value, event = compare.Y, paidEvent(fn, compare.Y, compare.X)
			}
			if event == "" || !startsWork(c, compare) {
				return false
			}
			fill := messageCall(c, rootOf(value), compare, 0)
			if fill == nil || reported[fill] || examinesSender(c, engine.Frame(fill.Parent()), make(map[*ssa.Function]bool), 0) {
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

// paidEvent returns the text of v if a payment provider tells with it that a customer paid, or "". The code compares v with
// the value status.
func paidEvent(fn *ssa.Function, status, v ssa.Value) string {
	text, _ := inspect.StringConst(v)
	if slices.Contains(paidEvents, text) ||
		slices.Contains(paidWords, text) && (getsNotice(engine.Frame(fn)) || isTransactionStatus(status)) {
		return text
	}
	return ""
}

// getsNotice reports whether the name of fn, or of the type with the method fn, tells that it gets a message from a
// different server.
func getsNotice(fn *ssa.Function) bool {
	if namesNotice.Matches(fn.Name()) {
		return true
	}
	if fn.Signature.Recv() == nil {
		return false
	}
	name := inspect.TypeName(fn.Signature.Recv().Type())
	return namesNotice.Matches(name[strings.LastIndex(name, ".")+1:])
}

// isTransactionStatus reports whether v has the value of a field or an element such as transaction_status.
func isTransactionStatus(v ssa.Value) bool {
	for range engine.MaxSteps {
		switch x := engine.Origin(inspect.Unconverted(inspect.MadeFrom(v))).(type) {
		case *ssa.Extract:
			v = x.Tuple
		case *ssa.TypeAssert:
			v = x.X
		case *ssa.UnOp:
			v = x.X
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return ok && strings.EqualFold(field.Name(), "TransactionStatus")
		case *ssa.Lookup:
			key, _ := inspect.StringConst(x.Index)
			return strings.EqualFold(strings.ReplaceAll(key, "_", ""), "TransactionStatus")
		case *ssa.Parameter:
			return strings.EqualFold(x.Name(), "transactionStatus")
		default:
			return false
		}
	}
	return false
}

// startsWork reports whether the code possibly changes data if the two sides of compare are equal. A handler that only
// writes a log message and a reply does no damage.
func startsWork(c *inspect.Checker, compare *ssa.BinOp) bool {
	return slices.ContainsFunc(*compare.Referrers(), func(ref ssa.Instruction) bool {
		branch, ok := ref.(*ssa.If)
		if !ok {
			return false
		}
		next := branch.Block().Succs[0]
		if compare.Op == token.NEQ {
			next = branch.Block().Succs[1]
		}
		return selectsText(next) || slices.ContainsFunc(next.Parent().Blocks, func(b *ssa.BasicBlock) bool {
			return next.Dominates(b) && slices.ContainsFunc(b.Instrs, func(instr ssa.Instruction) bool {
				switch x := instr.(type) {
				case *ssa.Store:
					_, isField := x.Addr.(*ssa.FieldAddr) // order.Status = "paid"
					return isField
				case ssa.CallInstruction:
					return changesData(c, x.Common())
				}
				return false
			})
		})
	})
}

// selectsText reports whether a variable gets a constant text in the block b, as in status = "paid".
func selectsText(b *ssa.BasicBlock) bool {
	if len(b.Succs) != 1 {
		return false
	}
	at := slices.Index(b.Succs[0].Preds, b)
	return slices.ContainsFunc(b.Succs[0].Instrs, func(instr ssa.Instruction) bool {
		phi, ok := instr.(*ssa.Phi)
		if !ok {
			return false
		}
		text, _ := inspect.StringConst(phi.Edges[at])
		return text != ""
	})
}

// changesData reports whether call possibly changes the data of the program. A function of the standard library or of a web
// framework does not, but a database does.
func changesData(c *inspect.Checker, call *ssa.CallCommon) bool {
	callee := engine.CalleeOf(call)
	if callee == nil {
		_, isBuiltin := call.Value.(*ssa.Builtin)
		return !isBuiltin
	}
	if callee.Pkg() == nil || inspect.WritesLog(callee.Name()) || namesAnswer.Matches(callee.Name()) {
		return false
	}
	path := callee.Pkg().Path()
	first, _, _ := strings.Cut(path, "/")
	return !namesFramework.Matches(path) && (strings.Contains(first, ".") || path == "database/sql" || inspect.InModule(c.Pass, callee.Pkg()))
}

// rootOf returns the variable or the parameter that has v in a field or in an element, as in event.Data["status"].(string),
// or nil.
func rootOf(v ssa.Value) ssa.Value {
	for range engine.MaxSteps {
		v = engine.Origin(inspect.Unconverted(inspect.MadeFrom(v)))
		switch x := v.(type) {
		case *ssa.Parameter:
			return x
		case *ssa.Alloc:
			if param := copiedParam(x); param != nil {
				return param
			}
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
			if !keepsMeaning.HasFunc(engine.CalleeOf(&x.Call)) {
				return nil
			}
			v = x.Call.Args[0]
		default:
			return nil
		}
	}
	return nil
}

// copiedParam returns the parameter that variable has, or nil. go/ssa makes such a variable for a parameter that is a struct.
func copiedParam(variable *ssa.Alloc) (param *ssa.Parameter) {
	for _, ref := range *variable.Referrers() {
		if store, ok := ref.(*ssa.Store); ok && store.Addr == variable {
			if param, ok = store.Val.(*ssa.Parameter); !ok {
				return nil // the code gives the variable a different value
			}
		}
	}
	return param
}

// messageCall returns the call that fills data from a request before the instruction at, or nil. If data is a parameter, a
// function of the same package fills it. depth is the number of calls between that function and at.
func messageCall(c *inspect.Checker, data ssa.Value, at ssa.Instruction, depth int) (fill *ssa.Call) {
	if param, ok := data.(*ssa.Parameter); ok && depth < 3 {
		return callerMessage(c, param, depth)
	}
	variable, ok := data.(*ssa.Alloc)
	if !ok {
		return nil
	}
	engine.AnyInstr(variable.Parent(), func(instr ssa.Instruction) bool {
		call, ok := instr.(*ssa.Call)
		if ok && inspect.FillsFromRequest(call) && (call.Parent() != at.Parent() || inspect.CanFollow(call, at)) &&
			slices.ContainsFunc(inspect.ArgsOf(&call.Call), func(arg ssa.Value) bool { return inspect.MadeFrom(arg) == data }) {
			fill = call
		}
		return fill != nil
	})
	return fill
}

// callerMessage is messageCall for the arguments that the functions of the package give to param.
func callerMessage(c *inspect.Checker, param *ssa.Parameter, depth int) (fill *ssa.Call) {
	index := slices.Index(param.Parent().Params, param)
	for _, fn := range c.Prog.Funcs {
		engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
			call, ok := instr.(ssa.CallInstruction)
			if ok && call.Common().StaticCallee() == param.Parent() && index < len(call.Common().Args) {
				fill = messageCall(c, rootOf(call.Common().Args[index]), call, depth+1)
			}
			return fill != nil
		})
		if fill != nil {
			break
		}
	}
	return fill
}

// examinesSender reports whether fn, or a function of the package that it uses, possibly examines who sent a request, or asks
// the payment provider. depth is the number of calls between the handler and fn.
func examinesSender(c *inspect.Checker, fn *ssa.Function, seen map[*ssa.Function]bool, depth int) bool {
	if seen[fn] || depth > 3 {
		return false
	}
	seen[fn] = true
	if namesSender.Matches(fn.Name()) {
		return true
	}
	return engine.AnyInstr(fn, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.FieldAddr:
			field, ok := engine.FieldVar(x)
			return ok && namesSender.Matches(field.Name())
		case *ssa.Lookup:
			key, _ := inspect.StringConst(x.Index)
			return namesSender.Matches(key)
		case ssa.CallInstruction:
			callee := engine.CalleeOf(x.Common())
			if callee == nil {
				return false
			}
			if asksServer.HasFunc(callee) || readsMoreHeaders.HasFunc(callee) || namesSender.Matches(callee.Name()) && !examinesFields(c, callee) {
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

// examinesFields reports whether callee is a function of a library that examines only the form of the data, such as
// Validate of echo.
func examinesFields(c *inspect.Checker, callee *types.Func) bool {
	return strings.HasPrefix(callee.Name(), "Validat") && callee.Pkg() != nil && !inspect.InModule(c.Pass, callee.Pkg())
}
